#ifndef __CRYPT_PRIVATE_H__
#define __CRYPT_PRIVATE_H__

#include "crypt.h"

/**
 * @brief The context defines a session wherein the same key is used. As long
 *  as the context is passed the same state is maintained. The mutation of the
 *  key stream increases the period of the keystream.
 *
 * NOTE: I'm assuming here that there are no weird restrictions, and the the
 * systems using this library will all be okay with including an dynamic
 * allocator implementation.
 */
struct crypt_context
{
    unsigned i;  ///< Indicates how far into the input stream we are
    /**
     * NOTE: uint_fast16_t could also be chosen for tradeoff between code size
     * and ram usage, and may save RAM without sacrificing code space on some
     * platforms (e.g. ARM thumb). "unsigned" matches the length variable in
     * crypt_buffer.
     */
    unsigned key_length; ///< The length of `key`
    /**
     * NOTE: using a pointer here would require the user to pass a pointer to
     * a mutable copy of their key, which would be an awkward contract to
     * enforce, but could save RAM.
     */
    uint8_t key[];  ///< Flexible array member of length `key_length`
};

#endif /* __CRYPT_PRIVATE_H__ */