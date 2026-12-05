#include "managed_switch.h"
#include "managed_network.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstring>
#include <iostream>
#include <limits>
#include <map>
#include <memory>
#include <sstream>
#include <string_view>

namespace bridgeanything::app {
namespace {

constexpr std::size_t header_limit = 8192;
constexpr std::size_t client_limit = 16;

struct Fd {
    int value{-1};
    ~Fd() { if (value >= 0) close(value); }
    Fd() = default;
    explicit Fd(int fd) : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
};

struct ApiError : std::runtime_error {
    int status;
    ApiError(int code, const std::string& message) : std::runtime_error(message), status(code) {}
};

struct Request {
    std::string method, path;
    std::map<std::string, std::string> headers;
    std::size_t header_size{}, body_size{};
};

std::string trim(std::string value) {
    const auto start = value.find_first_not_of(" \t");
    if (start == std::string::npos) return {};
    return value.substr(start, value.find_last_not_of(" \t") - start + 1);
}

std::optional<Request> parse_request(const std::string& input) {
    const auto end = input.find("\r\n\r\n");
    if (end == std::string::npos) {
        if (input.size() > header_limit) throw ApiError(431, "HTTP headers exceed 8 KiB");
        return {};
    }
    if (end + 4 > header_limit) throw ApiError(431, "HTTP headers exceed 8 KiB");
    const auto first = input.find("\r\n");
    std::istringstream line(input.substr(0, first));
    Request request;
    std::string protocol, extra;
    if (!(line >> request.method >> request.path >> protocol) || (line >> extra) ||
        (protocol != "HTTP/1.1" && protocol != "HTTP/1.0")) throw ApiError(400, "invalid HTTP request line");
    std::size_t offset = first + 2;
    while (offset < end) {
        const auto next = input.find("\r\n", offset);
        const auto header = input.substr(offset, next - offset);
        const auto colon = header.find(':');
        if (colon == std::string::npos || colon == 0) throw ApiError(400, "invalid HTTP header");
        auto key = header.substr(0, colon);
        if (!std::all_of(key.begin(), key.end(), [](char ch) {
            return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '-';
        })) throw ApiError(400, "invalid HTTP header name");
        for (auto& ch : key) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
        if (!request.headers.emplace(key, trim(header.substr(colon + 1))).second) {
            throw ApiError(400, "duplicate HTTP header");
        }
        offset = next + 2;
    }
    if (request.headers.contains("transfer-encoding")) throw ApiError(400, "Transfer-Encoding is unsupported");
    if (request.headers.contains("content-length")) {
        const auto& length = request.headers.at("content-length");
        const auto result = std::from_chars(length.data(), length.data() + length.size(), request.body_size);
        if (result.ec != std::errc{} || result.ptr != length.data() + length.size()) {
            throw ApiError(400, "invalid Content-Length");
        }
    } else if (request.method != "GET") throw ApiError(411, "Content-Length is required");
    if (request.body_size > max_switch_document) throw ApiError(413, "request body exceeds 256 KiB");
    request.header_size = end + 4;
    return request;
}

Json parse_json(const std::string& body) {
    std::vector<std::optional<std::set<std::string>>> containers;
    const auto callback = [&containers](int, Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::object_start || event == Json::parse_event_t::array_start) {
            if (containers.size() >= 16) throw ApiError(400, "JSON nesting exceeds 16 levels");
            if (event == Json::parse_event_t::object_start) containers.emplace_back(std::set<std::string>{});
            else containers.emplace_back(std::nullopt);
        } else if (event == Json::parse_event_t::object_end || event == Json::parse_event_t::array_end) {
            containers.pop_back();
        } else if (event == Json::parse_event_t::key) {
            if (!containers.back()->insert(value.get<std::string>()).second) throw ApiError(400, "duplicate JSON key");
        }
        return true;
    };
    return Json::parse(body, callback);
}

class Controller {
public:
    explicit Controller(std::string path) : path_(std::move(path)), state_(load_switch_config(path_)) {
        serialize_switch_config(state_);
        network_.apply(state_);
    }
    const Json& state() const { return state_; }
    void shutdown() { network_.shutdown(); }

    void commit(Json desired) {
        if (state_.at("revision").get<std::uint64_t>() == 0x7fffffffffffffffULL) {
            throw ApiError(409, "configuration revision exhausted");
        }
        desired["revision"] = state_.at("revision").get<std::uint64_t>() + 1;
        desired = validate_switch_config(std::move(desired));
        serialize_switch_config(desired);
        network_.apply(desired);
        try { save_switch_config(path_, desired); }
        catch (const std::exception& error) {
            const std::string original = error.what();
            try {
                network_.apply(state_);
                const auto* persistence = dynamic_cast<const SwitchPersistenceError*>(&error);
                if (persistence && persistence->replaced) save_switch_config(path_, state_);
            } catch (const std::exception& rollback) {
                throw SwitchFatalError("configuration persistence failed: " + original +
                                       "; rollback failed: " + rollback.what());
            }
            throw ApiError(500, "configuration persistence failed; runtime rolled back: " + original);
        }
        state_ = std::move(desired);
    }

    Json handle(const Request& request, const std::string& body) {
        if (request.method == "GET") {
            if (request.path != "/v1/state") throw ApiError(404, "unknown API endpoint");
            if (!body.empty()) throw ApiError(400, "GET must not have a body");
            return state_;
        }
        if (request.method != "PUT" && request.method != "POST" && request.method != "DELETE") {
            throw ApiError(405, "supported methods: GET, PUT, POST, DELETE");
        }
        const auto match = request.headers.find("if-match");
        if (match == request.headers.end()) throw ApiError(428, "If-Match revision is required");
        if (match->second != "\"" + std::to_string(state_.at("revision").get<std::uint64_t>()) + "\"") {
            throw ApiError(412, "configuration revision conflict");
        }
        const auto content_type = request.headers.find("content-type");
        if (content_type == request.headers.end() || content_type->second != "application/json") {
            throw ApiError(415, "Content-Type must be application/json");
        }
        auto object = parse_json(body);
        if (request.path == "/v1/state" && request.method == "PUT") {
            commit(std::move(object));
            return state_;
        }
        constexpr std::string_view prefix = "/v1/";
        if (!std::string_view(request.path).starts_with(prefix)) throw ApiError(404, "unknown API endpoint");
        const auto collection = request.path.substr(prefix.size());
        static const std::map<std::string, std::vector<std::string>> keys{
            {"bridges", {"name"}}, {"taps", {"name"}}, {"ports", {"interface"}},
            {"vlans", {"name"}}, {"routes", {"destination"}}, {"policies", {"from", "to"}}};
        const auto identifier = keys.find(collection);
        if (identifier == keys.end()) throw ApiError(404, "unknown resource collection");
        if (request.method == "PUT") throw ApiError(405, "use POST/DELETE collection or PUT /v1/state");
        if (!object.is_object()) throw ApiError(400, "resource body must be an object");
        for (const auto& key : identifier->second) {
            if (!object.contains(key) || !object.at(key).is_string()) throw ApiError(400, "missing resource identifier: " + key);
        }
        auto desired = state_;
        auto& array = desired.at(collection);
        const auto found = std::find_if(array.begin(), array.end(), [&](const Json& item) {
            return std::all_of(identifier->second.begin(), identifier->second.end(),
                               [&](const std::string& key) { return item.at(key) == object.at(key); });
        });
        if (request.method == "POST") {
            if (found != array.end()) throw ApiError(409, "resource already exists");
            array.push_back(std::move(object));
        } else {
            if (object.size() != identifier->second.size()) throw ApiError(400, "DELETE accepts identifier fields only");
            if (found == array.end()) throw ApiError(404, "resource not found");
            array.erase(found);
        }
        commit(std::move(desired));
        return state_;
    }

private:
    std::string path_;
    Json state_;
    ManagedNetwork network_;
};

struct Client {
    Fd fd;
    std::string input, output;
    std::size_t written{};
    Clock::time_point deadline{Clock::now() + std::chrono::seconds(10)};
    explicit Client(int value) : fd(value) {}
};

class ApiServer {
public:
    explicit ApiServer(std::string path) : path_(std::move(path)) {
        if (path_.size() >= sizeof(sockaddr_un::sun_path)) throw std::runtime_error("API socket path is too long");
        struct stat existing{};
        if (lstat(path_.c_str(), &existing) == 0) throw std::runtime_error("API socket path already exists: " + path_);
        if (errno != ENOENT) throw_errno("inspect API socket path");
        listener_.value = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (listener_.value < 0) throw_errno("create API socket");
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path, path_.c_str(), path_.size() + 1);
        const auto mask = umask(0077);
        const auto result = bind(listener_.value, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        const auto error = errno;
        umask(mask);
        if (result < 0) { errno = error; throw_errno("bind API socket"); }
        try {
            if (lstat(path_.c_str(), &identity_) < 0) throw_errno("inspect bound API socket");
            owned_ = true;
            if (chmod(path_.c_str(), 0600) < 0) throw_errno("protect API socket");
            if (listen(listener_.value, static_cast<int>(client_limit)) < 0) throw_errno("listen on API socket");
        } catch (...) { cleanup(); throw; }
    }
    ~ApiServer() { cleanup(); }

    void run(int signal_fd, Controller& controller, const std::string& config_path,
             const std::function<void()>& on_ready) {
        if (on_ready) on_ready();
        std::cout << "bridgeanything managed switch running: socket=" << path_ << '\n';
        while (true) {
            std::vector<pollfd> descriptors{{signal_fd, POLLIN, 0}, {listener_.value, POLLIN, 0}};
            for (const auto& client : clients_) descriptors.push_back(
                {client->fd.value, static_cast<short>(client->output.empty() ? POLLIN : POLLOUT), 0});
            const auto result = poll(descriptors.data(), descriptors.size(), 250);
            if (result < 0) {
                if (errno == EINTR) continue;
                throw_errno("poll managed switch");
            }
            if (descriptors[0].revents & POLLIN) {
                signalfd_siginfo signal{};
                const auto count = read(signal_fd, &signal, sizeof(signal));
                if (count != sizeof(signal)) throw_errno("read managed switch signal");
                if (signal.ssi_signo == SIGINT || signal.ssi_signo == SIGTERM) return;
                if (signal.ssi_signo == SIGUSR1) {
                    try {
                        controller.commit(load_switch_config(config_path));
                        std::cerr << "managed configuration reloaded: revision=" << controller.state().at("revision") << '\n';
                    } catch (const SwitchFatalError&) { throw; }
                    catch (const std::exception& error) { std::cerr << "managed reload rejected: " << error.what() << '\n'; }
                }
            }
            for (std::size_t i = clients_.size(); i > 0; --i) {
                auto& client = *clients_[i - 1];
                const auto events = descriptors[i + 1].revents;
                bool remove = (events & (POLLERR | POLLNVAL)) != 0;
                if (Clock::now() >= client.deadline) {
                    if (client.output.empty()) response(client, 408, Json{{"error", "request timed out"}}, controller.state());
                    else { std::cerr << "API response timed out\n"; remove = true; }
                }
                if (!remove && (events & POLLIN) && client.output.empty()) receive(client, controller);
                if (!remove && !client.output.empty() && (events & POLLOUT)) {
                    const auto count = send(client.fd.value, client.output.data() + client.written,
                                            client.output.size() - client.written, MSG_NOSIGNAL);
                    if (count > 0) client.written += static_cast<std::size_t>(count);
                    else if (count < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) remove = true;
                    if (client.written == client.output.size()) remove = true;
                }
                if ((events & POLLHUP) && client.output.empty()) remove = true;
                if (remove) clients_.erase(clients_.begin() + static_cast<std::ptrdiff_t>(i - 1));
            }
            if (descriptors[1].revents & POLLIN) {
                for (std::size_t accepted = 0; accepted < client_limit; ++accepted) {
                    const auto fd = accept4(listener_.value, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (fd < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        if (errno == EINTR) continue;
                        throw_errno("accept API client");
                    }
                    if (clients_.size() == client_limit) {
                        static constexpr char busy[] = "HTTP/1.1 503 Error\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                        send(fd, busy, sizeof(busy) - 1, MSG_NOSIGNAL);
                        close(fd);
                        std::cerr << "API client limit reached\n";
                    } else {
                        Fd guard(fd);
                        auto client = std::make_unique<Client>(fd);
                        guard.value = -1;
                        clients_.push_back(std::move(client));
                    }
                }
            }
        }
    }

private:
    void cleanup() noexcept {
        if (!owned_) return;
        struct stat status{};
        if (lstat(path_.c_str(), &status) == 0 && status.st_dev == identity_.st_dev &&
            status.st_ino == identity_.st_ino && S_ISSOCK(status.st_mode)) {
            if (unlink(path_.c_str()) < 0) std::cerr << "warning: cannot remove API socket: " << std::strerror(errno) << '\n';
        } else std::cerr << "warning: API socket disappeared or was replaced; leaving path untouched\n";
        owned_ = false;
    }

    void response(Client& client, int status, const Json& body, const Json& state) {
        const auto contents = body.dump() + "\n";
        client.output = "HTTP/1.1 " + std::to_string(status) + (status == 200 ? " OK" : " Error") +
            "\r\nContent-Type: application/json\r\nConnection: close\r\nETag: \"" +
            std::to_string(state.at("revision").get<std::uint64_t>()) + "\"\r\nContent-Length: " +
            std::to_string(contents.size()) + "\r\n\r\n" + contents;
        client.deadline = Clock::now() + std::chrono::seconds(10);
    }

    void receive(Client& client, Controller& controller) {
        try {
            std::array<char, 8192> buffer{};
            const auto count = recv(client.fd.value, buffer.data(), buffer.size(), 0);
            if (count < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) return;
                throw ApiError(400, "failed reading request");
            }
            if (count == 0) throw ApiError(400, "incomplete HTTP request");
            client.input.append(buffer.data(), static_cast<std::size_t>(count));
            const auto request = parse_request(client.input);
            if (!request || client.input.size() < request->header_size + request->body_size) return;
            if (client.input.size() != request->header_size + request->body_size) {
                throw ApiError(400, "HTTP pipelining/trailing bytes are unsupported");
            }
            response(client, 200, controller.handle(*request, client.input.substr(request->header_size)), controller.state());
        } catch (const SwitchFatalError&) { throw; }
        catch (const ApiError& error) { response(client, error.status, Json{{"error", error.what()}}, controller.state()); }
        catch (const Json::exception& error) { response(client, 400, Json{{"error", error.what()}}, controller.state()); }
        catch (const std::invalid_argument& error) { response(client, 400, Json{{"error", error.what()}}, controller.state()); }
        catch (const std::runtime_error& error) { response(client, 409, Json{{"error", error.what()}}, controller.state()); }
    }

    std::string path_;
    Fd listener_;
    struct stat identity_{};
    bool owned_{false};
    std::vector<std::unique_ptr<Client>> clients_;
};

}  // namespace

void run_managed_switch(const ProgramOptions& options, const std::function<void()>& on_ready) {
    sigset_t mask;
    if (sigemptyset(&mask) < 0 || sigaddset(&mask, SIGINT) < 0 ||
        sigaddset(&mask, SIGTERM) < 0 || sigaddset(&mask, SIGUSR1) < 0 ||
        sigprocmask(SIG_BLOCK, &mask, nullptr) < 0) throw_errno("block managed switch signals");
    Fd signals(signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK));
    if (signals.value < 0) throw_errno("create managed switch signal fd");
    ApiServer server(*options.api_socket);
    Controller controller(*options.managed_config);
    server.run(signals.value, controller, *options.managed_config, on_ready);
    controller.shutdown();
}

}  // namespace bridgeanything::app
