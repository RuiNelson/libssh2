/* Copyright (C) The libssh2 project and its contributors.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SwiftSFTP extensions: public accessors for state and helpers that libssh2
 * keeps internal. Not part of upstream libssh2.
 */

#include "libssh2_priv.h"
#include "libssh2_swiftsftp.h"

/* libssh2 keeps RFC 8308 server-sig-algs privately for its RSA signature
   upgrades. Selecting among several user keys needs the same list. */
LIBSSH2_API const char *
libssh2_session_server_sign_algorithms(LIBSSH2_SESSION *session)
{
    if(!session)
        return NULL;
    return session->server_sign_algorithms;
}

/* OpenSSL has no bcrypt_pbkdf. libssh2 already compiles OpenBSD's for its own
   key parsing. */
LIBSSH2_API int
libssh2_swiftsftp_bcrypt_pbkdf(const char *pass, size_t passlen,
                               const unsigned char *salt, size_t saltlen,
                               unsigned char *key, size_t keylen,
                               unsigned int rounds)
{
    return ssh2_bcrypt_pbkdf(pass, passlen, salt, saltlen, key, keylen,
                             rounds);
}
