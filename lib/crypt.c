#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "crypt_private.h"

CRYPT_ATTR_VERSION const char * crypt_get_version(void)
{
    return CRYPT_VERSION;
}

CRYPT_ATTR_CREATE struct crypt_context * crypt_context_create(const uint8_t * key, unsigned length)
{
    if (key == NULL || length == 0)
    {
        return NULL;
    }
    
    struct crypt_context * context = malloc(sizeof(struct crypt_context) + length);
    if (context == NULL)
    {
        return NULL;
    }

    context->key_length = length;
    context->i = 0;
    memcpy(context->key, key, length);

    return context;
}

CRYPT_ATTR_DESTROY void crypt_context_destroy(struct crypt_context * context)
{
    if (context != NULL)
    {
        memset(context, 0, sizeof(struct crypt_context) + context->key_length);
        free(context);
    }
}

CRYPT_ATTR_BUFFER int crypt_buffer(struct crypt_context * context, uint8_t * output, const uint8_t * input, unsigned length)
{
    if (context == NULL || output == NULL || input == NULL)
    {
        return -EINVAL;
    }

    uint8_t * const k = context->key;
    const unsigned key_length = context->key_length;
    unsigned i = context->i;

    /**
     * NOTE: "i" can be manipulated by the caller, even if the struct definition
     * is hidden, this is a buffer overrun vulnerability otherwise.
     */
    if (i >= key_length)
    {
        return -EINVAL;
    }

    if (length == 0)
    {
        return 0;
    }

    unsigned j;
    for (j = 0; j < length; j++)
    {
        /**
         * NOTE: this is serially dependant, so vectorizing the XOR would
         * require pre-calculated values to be stored in RAM, and the total
         * speedup would be limited.
         */
        k[i] += i;
        output[j] = input[j] ^ k[i];
        i = (i + 1) % key_length;
    }

    context->i = i;

    return 0;
}
