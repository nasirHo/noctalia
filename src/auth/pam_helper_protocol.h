#pragma once

// Wire format between the shell and noctalia-pam-helper.
//
// shell -> helper (stdin):  u8 version, u32 length, password bytes
// helper -> shell (stdout): u8 version, u8 Status, i32 PAM return code
//   (written on a private copy of stdout; the helper points fd 1 at /dev/null)
//
// Both sides lead with kProtocolVersion so a running shell and a helper from
// a newer package fail cleanly instead of misreading each other. On a version
// mismatch the helper replies with its version only. The helper exits 0 on
// success, 1 on a reported failure and 2 on a protocol error.

#include <cstddef>
#include <cstdint>

namespace pam_helper {

  constexpr std::uint8_t kProtocolVersion = 1;
  constexpr std::size_t kMaxPasswordBytes = 64 * 1024;

  enum class Status : std::uint8_t {
    Success = 0,
    Failed = 1,
    UserUnavailable = 2,
    StartFailed = 3,
  };

  constexpr Status kLastStatus = Status::StartFailed;

  constexpr int kExitSuccess = 0;
  constexpr int kExitFailure = 1;
  constexpr int kExitProtocolError = 2;

} // namespace pam_helper
