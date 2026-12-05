#include "bridge_manager.h"
#include "managed_switch.h"
#include "bridge_daemon.h"

#include <signal.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <utility>

namespace bridgeanything::app {

namespace {

struct GroupPort {
    std::string group;
    std::string name;
    int fd{-1};
};

class BridgeManager {
public:
    explicit BridgeManager(std::vector<Options> options) {
        try {
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGINT);
            sigaddset(&mask, SIGTERM);
            sigaddset(&mask, SIGUSR1);
            if (sigprocmask(SIG_BLOCK, &mask, nullptr) < 0) throw_errno("sigprocmask");
            signal_fd_ = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
            if (signal_fd_ < 0) throw_errno("signalfd");
            epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
            if (epoll_fd_ < 0) throw_errno("epoll_create1");
            add_epoll(signal_fd_);

            if (std::any_of(options.begin(), options.end(),
                            [](const Options& entry) { return ip_mode(entry.mode); })) {
                forwarding_ = std::make_shared<ForwardingState>();
            }
            workers_.reserve(options.size());
            group_ports_.reserve(options.size());
            for (std::size_t i = 0; i < options.size(); ++i) {
                options[i].gateway_mac[4] = static_cast<std::uint8_t>((i + 1U) >> 8U);
                options[i].gateway_mac[5] = static_cast<std::uint8_t>((i + 1U) & 0xffU);
                try {
                    workers_.push_back(std::make_unique<BridgeDaemon>(options[i], i, forwarding_));
                } catch (const std::exception& error) {
                    if (options[i].name.empty()) throw;
                    throw std::runtime_error("bridge section " + options[i].name + ": " +
                                             error.what());
                }
                add_epoll(workers_.back()->fd());
            }
            for (std::size_t i = 0; i < options.size(); ++i) {
                if (!options[i].group) continue;
                const auto count = std::count_if(options.begin(), options.end(), [&](const auto& entry) {
                    return entry.group == options[i].group;
                });
                if (count < 2) continue;
                const std::string name = "bg" + std::to_string(static_cast<unsigned long>(getpid())) +
                                         "x" + std::to_string(i);
                const auto tap = create_bridge_tap(name, *options[i].bridge);
                group_ports_.push_back(GroupPort{*options[i].group, name, tap.fd});
                add_epoll(tap.fd);
            }
        } catch (...) {
            cleanup();
            throw;
        }
    }

    ~BridgeManager() { cleanup(); }
    BridgeManager(const BridgeManager&) = delete;
    BridgeManager& operator=(const BridgeManager&) = delete;

    std::optional<std::vector<Options>> run(const std::function<void()>& on_ready,
        const std::function<std::vector<Options>()>& reload) {
        std::cerr << "bridgeanything running: bridges=" << workers_.size() << '\n';
        std::array<epoll_event, 32> events{};
        std::vector<std::uint8_t> buffer(max_frame_size);
        if (on_ready) on_ready();
        auto last_tick = Clock::now();
        while (true) {
            const int count = epoll_wait(epoll_fd_, events.data(),
                                         static_cast<int>(events.size()), 1000);
            if (count < 0) {
                if (errno == EINTR) continue;
                throw_errno("manager epoll_wait");
            }
            for (int i = 0; i < count; ++i) {
                const int fd = events[static_cast<std::size_t>(i)].data.fd;
                if (fd == signal_fd_) {
                    bool restart = false;
                    while (true) {
                        signalfd_siginfo info{};
                        const ssize_t length = read(signal_fd_, &info, sizeof(info));
                        if (length < 0) {
                            if (errno == EINTR) continue;
                            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                            throw_errno("read manager signal");
                        }
                        if (length != static_cast<ssize_t>(sizeof(info))) {
                            throw std::runtime_error("short manager signal read");
                        }
                        if (info.ssi_signo == SIGINT || info.ssi_signo == SIGTERM) {
                            return std::nullopt;
                        }
                        if (info.ssi_signo == SIGUSR1) restart = true;
                    }
                    if (restart) {
                        try {
                            auto updated = reload();
                            std::cerr << "SIGUSR1: restarting bridges with reloaded configuration\n";
                            return updated;
                        } catch (const std::exception& error) {
                            std::cerr << "configuration reload rejected; keeping current bridges: "
                                      << error.what() << '\n';
                        }
                    }
                } else {
                    const auto worker = std::find_if(workers_.begin(), workers_.end(),
                        [fd](const auto& entry) { return entry->fd() == fd; });
                    if (worker != workers_.end()) {
                        (*worker)->service();
                    } else {
                        const auto port = std::find_if(group_ports_.begin(), group_ports_.end(),
                            [fd](const auto& entry) { return entry.fd == fd; });
                        if (port != group_ports_.end()) forward_group(*port, buffer);
                    }
                }
            }
            if (Clock::now() - last_tick >= std::chrono::seconds(1)) {
                for (const auto& worker : workers_) worker->service();
                last_tick = Clock::now();
            }
        }
    }

private:
    void add_epoll(int fd) {
        epoll_event event{};
        event.events = EPOLLIN;
        event.data.fd = fd;
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, fd, &event) < 0) {
            throw_errno("manager epoll_ctl add");
        }
    }

    void forward_group(const GroupPort& source, std::vector<std::uint8_t>& buffer) {
        for (std::size_t packets = 0; packets < max_packets_per_event; ++packets) {
            const ssize_t length = read(source.fd, buffer.data(), buffer.size());
            if (length < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                if (errno == EINTR) continue;
                throw_errno("read group TAP " + source.name);
            }
            if (length == 0) return;
            for (const auto& target : group_ports_) {
                if (target.fd == source.fd || target.group != source.group) continue;
                const ssize_t written = write(target.fd, buffer.data(),
                                              static_cast<std::size_t>(length));
                if (written != length) {
                    std::cerr << "write group TAP " << target.name << ": "
                              << (written < 0 ? std::strerror(errno) : "short write") << '\n';
                }
            }
        }
    }

    void cleanup() noexcept {
        if (epoll_fd_ >= 0) close(epoll_fd_);
        epoll_fd_ = -1;
        for (const auto& port : group_ports_) {
            if (port.fd >= 0) close(port.fd);
        }
        group_ports_.clear();
        workers_.clear();
        forwarding_.reset();
        if (signal_fd_ >= 0) close(signal_fd_);
        signal_fd_ = -1;
    }

    int signal_fd_{-1};
    int epoll_fd_{-1};
    std::shared_ptr<ForwardingState> forwarding_;
    std::vector<std::unique_ptr<BridgeDaemon>> workers_;
    std::vector<GroupPort> group_ports_;
};

}  // namespace

void run_bridges(ProgramOptions options, const std::function<void()>& on_ready) {
    if (options.managed_config) {
        run_managed_switch(options, on_ready);
        return;
    }
    bool first_start = true;
    while (true) {
        std::optional<std::vector<Options>> updated;
        {
            BridgeManager daemon(std::move(options.bridges));
            updated = daemon.run(first_start ? on_ready : std::function<void()>{},
                                  options.reload);
        }
        if (!updated) return;
        options.bridges = std::move(*updated);
        first_start = false;
    }
}

}  // namespace bridgeanything::app
