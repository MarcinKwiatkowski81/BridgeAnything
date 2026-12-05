#include "daemon_process.h"

#include "bridge_manager.h"
#include "linux_network.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <streambuf>
#include <string_view>
#include <utility>

namespace bridgeanything::app {
namespace {

struct StartupStatus {
    pid_t pid{};
    std::array<char, 2048> error{};
};

void send_status(int fd, const StartupStatus& status) {
    ssize_t sent;
    do {
        sent = send(fd, &status, sizeof(status), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0) throw_errno("report daemon startup");
    if (sent != static_cast<ssize_t>(sizeof(status))) {
        throw std::runtime_error("short daemon startup status write");
    }
}

void report_failure(int fd, const char* message) noexcept {
    StartupStatus status{};
    std::strncpy(status.error.data(), message, status.error.size() - 1);
    try {
        send_status(fd, status);
    } catch (const std::exception& error) {
        syslog(LOG_ERR, "%s", error.what());
    }
}

int await_startup(int fd, pid_t child) {
    int status{};
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) {
        const int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        throw_errno("wait for daemon launcher");
    }
    StartupStatus result{};
    ssize_t received;
    do {
        received = recv(fd, &result, sizeof(result), 0);
    } while (received < 0 && errno == EINTR);
    const int saved_errno = errno;
    close(fd);
    if (received < 0) {
        errno = saved_errno;
        throw_errno("read daemon startup status");
    }
    if (received != static_cast<ssize_t>(sizeof(result))) {
        throw std::runtime_error("daemon exited before reporting startup status");
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0 || result.pid <= 0) {
        result.error.back() = '\0';
        throw std::runtime_error(result.error[0] ? result.error.data() : "daemon launcher failed");
    }
    std::cout << "bridgeanything daemon started: pid=" << result.pid << '\n';
    return 0;
}

void detach_descriptors(int status_fd) {
    {
        const auto close_directory = [](DIR* directory) { closedir(directory); };
        const std::unique_ptr<DIR, decltype(close_directory)> directory(
            opendir("/proc/self/fd"), close_directory);
        if (!directory) throw_errno("inspect inherited daemon descriptors");
        while (true) {
            errno = 0;
            const auto* entry = readdir(directory.get());
            if (!entry) {
                if (errno != 0) throw_errno("read inherited daemon descriptors");
                break;
            }
            const std::string_view name(entry->d_name);
            int fd{};
            const auto parsed = std::from_chars(name.data(), name.data() + name.size(), fd);
            if (parsed.ec == std::errc{} && parsed.ptr == name.data() + name.size() &&
                fd > STDERR_FILENO && fd != status_fd && fd != dirfd(directory.get())) {
                close(fd);
            }
        }
    }
    const int null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd < 0) throw_errno("open /dev/null");
    for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; ++fd) {
        if (dup2(null_fd, fd) < 0) {
            const int saved_errno = errno;
            if (null_fd > STDERR_FILENO) close(null_fd);
            errno = saved_errno;
            throw_errno("redirect daemon standard descriptors");
        }
    }
    if (null_fd > STDERR_FILENO) close(null_fd);
}

class SyslogOutput : public std::streambuf {
public:
    SyslogOutput() {
        openlog("bridgeanything", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        previous_ = std::cerr.rdbuf(this);
    }
    ~SyslogOutput() override {
        flush_line();
        std::cerr.rdbuf(previous_);
        closelog();
    }

protected:
    int_type overflow(int_type value) override {
        if (traits_type::eq_int_type(value, traits_type::eof())) return traits_type::not_eof(value);
        const char ch = traits_type::to_char_type(value);
        if (ch == '\n') {
            flush_line();
        } else {
            line_[size_++] = ch;
            if (size_ == line_.size() - 1) flush_line();
        }
        return value;
    }

private:
    void flush_line() {
        if (size_ == 0) return;
        line_[size_] = '\0';
        syslog(LOG_INFO, "%s", line_.data());
        size_ = 0;
    }
    std::streambuf* previous_{};
    std::array<char, 1024> line_{};
    std::size_t size_{};
};

}  // namespace

int run_daemon(ProgramOptions options) {
    int channel[2]{};
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel) < 0) {
        throw_errno("create daemon startup channel");
    }
    for (auto& fd : channel) {
        if (fd > STDERR_FILENO) continue;
        const int duplicate = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (duplicate < 0) {
            const int saved_errno = errno;
            close(channel[0]);
            close(channel[1]);
            errno = saved_errno;
            throw_errno("preserve daemon startup channel");
        }
        close(fd);
        fd = duplicate;
    }
    std::cout.flush();
    std::cerr.flush();
    const pid_t child = fork();
    if (child < 0) {
        const int saved_errno = errno;
        close(channel[0]);
        close(channel[1]);
        errno = saved_errno;
        throw_errno("fork daemon launcher");
    }
    if (child > 0) {
        close(channel[1]);
        return await_startup(channel[0], child);
    }
    close(channel[0]);
    int status_fd = channel[1];
    try {
        if (setsid() < 0) throw_errno("create daemon session");
        const pid_t daemon = fork();
        if (daemon < 0) throw_errno("fork daemon");
        if (daemon > 0) {
            close(status_fd);
            _exit(0);
        }
    } catch (const std::exception& error) {
        report_failure(status_fd, error.what());
        close(status_fd);
        _exit(1);
    }
    try {
        if (chdir("/") < 0) throw_errno("set daemon working directory");
        umask(027);
        detach_descriptors(status_fd);
        SyslogOutput logging;
        run_bridges(std::move(options), [&]() {
            StartupStatus status{};
            status.pid = getpid();
            send_status(status_fd, status);
            close(status_fd);
            status_fd = -1;
        });
    } catch (const std::exception& error) {
        syslog(LOG_ERR, "bridgeanything: %s", error.what());
        if (status_fd >= 0) {
            report_failure(status_fd, error.what());
            close(status_fd);
        }
        return 1;
    }
    return 0;
}

}  // namespace bridgeanything::app
