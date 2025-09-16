#ifndef __CRYPT_H__
#define __CRYPT_H__

#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
    /**
     * NOTE: I wanted to use nonnull, but since I can't guaruntee we'll
     * define it: I must test the null pass case, which would be UB if I
     * include it.
     */
    #define CRYPT_ATTR_CREATE __attribute__((warn_unused_result, visibility("default")))
    #define CRYPT_ATTR_BUFFER __attribute__((visibility("default")))
    #define CRYPT_ATTR_DESTROY __attribute__((visibility("default")))
    #define CRYPT_ATTR_VERSION __attribute__((visibility("default")))
#else
    // For other compilers (like MSVC), these macros expand to nothing.
    #define CRYPT_ATTR_CREATE
    #define CRYPT_ATTR_BUFFER
    #define CRYPT_ATTR_DESTROY
    #define CRYPT_ATTR_VERSION
#endif

#define CRYPT_VERSION "1.0.0"  // Semantic Versioning: https://semver.org/

struct crypt_context;

/**
 * @brief Returns the version of the crypt library.
 */
CRYPT_ATTR_VERSION const char * crypt_get_version(void);

/**
 * @brief Creates and initializes a new crypt context for a given key.
 *
 * @param[in] key Pointer to the key buffer.
 * @param[in] length Length of the key in bytes l, where 0 < l <=256.
 * @return A pointer to the new context, or NULL on failure.
 */
CRYPT_ATTR_CREATE struct crypt_context * crypt_context_create(const uint8_t * key, unsigned length);

/**
 * @brief De-allocates and clears the memory of a crypt_context.
 */
CRYPT_ATTR_DESTROY void crypt_context_destroy(struct crypt_context * context);

/**
 * @brief 
 * 
 * @param[in] context Contains the cipher state, including the key.
 * @param[out] output Pointer to output buffer.
 * @param[in] input Pointer to input buffer.
 * @param[in] length Size of input and output buffers, where l >= 0.
 * @return 
 * 
 * NOTE: size_t would be a more "future proof" type for length but probably
 * not necessary. The max length was not specified.
 */
CRYPT_ATTR_BUFFER int crypt_buffer(struct crypt_context * context, uint8_t * output, const uint8_t * input, unsigned length);



#endif /* __CRYPT_H__ */