#include "auth/posix_io.h"
#include "tests/test_check.h"

#include <cerrno>
#include <fcntl.h>
#include <initializer_list>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace {

  using posix_io::UniqueFd;

  bool isOpen(int fd) { return ::fcntl(fd, F_GETFD) >= 0 || errno != EBADF; }

  void testUniqueFd() {
    int fds[2] = {-1, -1};
    TEST_CHECK(::pipe2(fds, O_CLOEXEC) == 0);
    const int readFd = fds[0];
    const int writeFd = fds[1];
    {
      UniqueFd read(readFd);
      UniqueFd write(writeFd);
      TEST_CHECK(read.valid());
      TEST_CHECK(read.get() == readFd);

      // Moving transfers ownership; the source no longer closes anything.
      UniqueFd moved(std::move(read));
      TEST_CHECK(!read.valid()); // NOLINT(bugprone-use-after-move)
      TEST_CHECK(moved.get() == readFd);

      // release() hands the fd back without closing it.
      const int released = write.release();
      TEST_CHECK(released == writeFd);
      TEST_CHECK(!write.valid());
      TEST_CHECK(isOpen(writeFd));
      write.reset(released);
    }
    TEST_CHECK(!isOpen(readFd));
    TEST_CHECK(!isOpen(writeFd));
  }

  void testMoveAboveStdio() {
    UniqueFd invalid;
    TEST_CHECK(!posix_io::moveAboveStdio(invalid));

    int fds[2] = {-1, -1};
    TEST_CHECK(::pipe2(fds, O_CLOEXEC) == 0);
    UniqueFd high(fds[0]);
    UniqueFd other(fds[1]);
    const int before = high.get();
    TEST_CHECK(posix_io::moveAboveStdio(high));
    TEST_CHECK(high.get() == before); // already above stderr: untouched
    TEST_CHECK(high.get() > STDERR_FILENO);
  }

  // Exit codes of the children in the takeOffStdio tests.
  constexpr int kChildOk = 0;
  constexpr int kChildSetupFailed = 10;
  constexpr int kChildTakeFailed = 11;
  constexpr int kChildBadFd = 12;
  constexpr int kChildStdioCloexec = 13;
  constexpr int kChildStdinNotNull = 14;
  constexpr int kChildStdoutWriteFailed = 15;
  constexpr int kChildChannelReadFailed = 16;
  constexpr int kChildChannelWriteFailed = 17;
  constexpr int kChildStdinNotKept = 18;

  // Takes `fd` off the given stdio fds and checks the private copy, then that a PAM
  // module's stray print on stdout reaches /dev/null. Exits on failure.
  UniqueFd takeOffStdioOrExit(int fd, std::initializer_list<int> stdioFds) {
    UniqueFd channel = posix_io::takeOffStdio(fd, stdioFds);
    if (!channel.valid()) {
      ::_exit(kChildTakeFailed);
    }
    if (channel.get() <= STDERR_FILENO || (::fcntl(channel.get(), F_GETFD) & FD_CLOEXEC) == 0) {
      ::_exit(kChildBadFd);
    }
    // Children of PAM modules still inherit (null) stdio.
    for (const int stdioFd : stdioFds) {
      if ((::fcntl(stdioFd, F_GETFD) & FD_CLOEXEC) != 0) {
        ::_exit(kChildStdioCloexec);
      }
    }
    const std::string stray = "Traceback: stray module output\n";
    if (::write(STDOUT_FILENO, stray.data(), stray.size()) != static_cast<ssize_t>(stray.size())) {
      ::_exit(kChildStdoutWriteFailed);
    }
    return channel;
  }

  // Runs in a forked child that, like noctalia-face-pam-helper, holds one socket as both
  // stdin and stdout. After takeOffStdio(), a PAM module's reads and writes on stdio must
  // reach /dev/null, not the socket.
  [[noreturn]] void takeSocketOffStdioChild(int socketFd) {
    if (::dup2(socketFd, STDIN_FILENO) < 0 || ::dup2(socketFd, STDOUT_FILENO) < 0) {
      ::_exit(kChildSetupFailed);
    }
    (void)::close(socketFd);

    const UniqueFd channel = takeOffStdioOrExit(STDIN_FILENO, {STDIN_FILENO, STDOUT_FILENO});
    // The parent's byte is already waiting on the socket: stdin must hit EOF instead.
    char byte = 0;
    if (::read(STDIN_FILENO, &byte, 1) != 0) {
      ::_exit(kChildStdinNotNull);
    }
    if (!posix_io::readAll(channel.get(), &byte, 1) || byte != 'q') {
      ::_exit(kChildChannelReadFailed);
    }
    const char reply = 'r';
    if (!posix_io::writeAll(channel.get(), &reply, 1)) {
      ::_exit(kChildChannelWriteFailed);
    }
    ::_exit(kChildOk);
  }

  // Runs in a forked child that, like noctalia-pam-helper, reads its request on stdin and
  // replies on stdout. Only stdout is taken off: stdin keeps the request.
  [[noreturn]] void takeReplyOffStdoutChild(int requestFd, int replyFd) {
    if (::dup2(requestFd, STDIN_FILENO) < 0 || ::dup2(replyFd, STDOUT_FILENO) < 0) {
      ::_exit(kChildSetupFailed);
    }
    (void)::close(requestFd);
    (void)::close(replyFd);

    const UniqueFd channel = takeOffStdioOrExit(STDOUT_FILENO, {STDOUT_FILENO});
    char byte = 0;
    if (!posix_io::readAll(STDIN_FILENO, &byte, 1) || byte != 'q') {
      ::_exit(kChildStdinNotKept);
    }
    const char reply = 'r';
    if (!posix_io::writeAll(channel.get(), &reply, 1)) {
      ::_exit(kChildChannelWriteFailed);
    }
    ::_exit(kChildOk);
  }

  // Everything the child sent on `fd` up to EOF, then its exit status.
  std::string readUntilChildExits(int fd, pid_t pid) {
    std::string received;
    char buf[256];
    while (true) {
      const ssize_t n = ::read(fd, buf, sizeof(buf));
      if (n < 0 && errno == EINTR) {
        continue;
      }
      TEST_CHECK(n >= 0);
      if (n == 0) {
        break;
      }
      received.append(buf, static_cast<std::size_t>(n));
    }
    int status = 0;
    pid_t waited = -1;
    do {
      waited = ::waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    TEST_CHECK(waited == pid);
    TEST_CHECK(WIFEXITED(status));
    TEST_CHECK(WEXITSTATUS(status) == kChildOk);
    return received;
  }

  void testTakeSocketOffStdio() {
    int sockets[2] = {-1, -1};
    TEST_CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
    UniqueFd parent(sockets[0]);
    UniqueFd child(sockets[1]);
    const char query = 'q';
    TEST_CHECK(posix_io::writeAll(parent.get(), &query, 1));

    const pid_t pid = ::fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      takeSocketOffStdioChild(child.get());
    }
    child.reset();

    // Only the reply on the private fd reaches the socket.
    TEST_CHECK(readUntilChildExits(parent.get(), pid) == "r");
  }

  void testTakeReplyOffStdout() {
    int request[2] = {-1, -1};
    int reply[2] = {-1, -1};
    TEST_CHECK(::pipe2(request, O_CLOEXEC) == 0);
    TEST_CHECK(::pipe2(reply, O_CLOEXEC) == 0);
    UniqueFd requestRead(request[0]);
    UniqueFd requestWrite(request[1]);
    UniqueFd replyRead(reply[0]);
    UniqueFd replyWrite(reply[1]);
    const char query = 'q';
    TEST_CHECK(posix_io::writeAll(requestWrite.get(), &query, 1));
    requestWrite.reset();

    const pid_t pid = ::fork();
    TEST_CHECK(pid >= 0);
    if (pid == 0) {
      takeReplyOffStdoutChild(requestRead.get(), replyWrite.get());
    }
    requestRead.reset();
    replyWrite.reset();

    // Only the reply on the private fd reaches the pipe.
    TEST_CHECK(readUntilChildExits(replyRead.get(), pid) == "r");
  }

  void testReadWriteAll() {
    int sockets[2] = {-1, -1};
    TEST_CHECK(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) == 0);
    UniqueFd a(sockets[0]);
    UniqueFd b(sockets[1]);
    const std::string payload = "hello";
    TEST_CHECK(posix_io::writeAll(a.get(), payload.data(), payload.size()));
    std::string received(payload.size(), '\0');
    TEST_CHECK(posix_io::readAll(b.get(), received.data(), received.size()));
    TEST_CHECK(received == payload);

    // EOF before the requested length is a failure.
    a.reset();
    char byte = 0;
    TEST_CHECK(!posix_io::readAll(b.get(), &byte, 1));
    // Writing to a closed peer fails instead of raising SIGPIPE.
    TEST_CHECK(!posix_io::writeAll(b.get(), payload.data(), payload.size()));
  }

  void testSecureClear() {
    std::string secret = "hunter2";
    posix_io::secureClear(secret);
    TEST_CHECK(secret.empty());
  }

} // namespace

int main() {
  testUniqueFd();
  testMoveAboveStdio();
  testTakeSocketOffStdio();
  testTakeReplyOffStdout();
  testReadWriteAll();
  testSecureClear();
  return 0;
}
