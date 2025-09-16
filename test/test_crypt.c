#include <string.h>
#include <errno.h>
#include <stdlib.h>

#include "unity.h"

#include "crypt.h"


static uint8_t key[] = { 0xc1, 0xab, 0xe5, 0xec, 0x1e, 0x7a };
static uint8_t output[256] = {0};
static uint8_t input[256] = {0};
static struct crypt_context * context = NULL;


void setUp(void)
{
    context = NULL;
    memset(output, 0, sizeof(output));
    memset(input, 0, sizeof(input));
}

void tearDown(void)
{
    crypt_context_destroy(context);
}

void test_crypt_buffer_null_context(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    int result = crypt_buffer(NULL, output, input, sizeof(input));
    TEST_ASSERT_EQUAL_INT(-EINVAL, result);
}

void test_crypt_buffer_null_output(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    int result = crypt_buffer(context, NULL, input, sizeof(input));
    TEST_ASSERT_EQUAL_INT(-EINVAL, result);
}

void test_crypt_buffer_null_input(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    int result = crypt_buffer(context, output, NULL, sizeof(input));
    TEST_ASSERT_EQUAL_INT(-EINVAL, result);
}

void test_crypt_buffer_null_key(void)
{
    uint8_t * null_key = NULL;
    context = crypt_context_create(null_key, sizeof(key));
    TEST_ASSERT_NULL(context);
}

void test_crypt_buffer_zero_length(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    int result = crypt_buffer(context, output, input, 0);
    TEST_ASSERT_EQUAL_INT(0, result);
}

void test_create_with_null_key(void)
{
    context = crypt_context_create(NULL, 16);
    TEST_ASSERT_NULL(context);
}

void test_create_with_zero_length_key(void)
{
    uint8_t dummy_key[] = {1, 2, 3};
    context = crypt_context_create(dummy_key, 0);
    TEST_ASSERT_NULL(context);
}

void test_create_with_valid_key(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
}

void test_destroy_null_context_is_safe(void)
{
    crypt_context_destroy(NULL);
}

void test_crypt_buffer_single_byte_key(void)
{
    uint8_t single_byte_key[] = {0x42};
    const uint8_t plaintext[] = "test";
    const uint8_t expected_ciphertext[] = {'t' ^ 0x42, 'e' ^ 0x42, 's' ^ 0x42, 't' ^ 0x42};

    context = crypt_context_create(single_byte_key, sizeof(single_byte_key));
    TEST_ASSERT_NOT_NULL(context);

    crypt_buffer(context, output, plaintext, sizeof(plaintext) - 1);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected_ciphertext, output, sizeof(expected_ciphertext));
}

void test_crypt_buffer_streaming(void)
{
    uint8_t plaintext[] = "Be in their flowing cups freshly remember\'d.\
This story shall the good man teach his son;\
And Crispin Crispian shall ne\'er go by,\
From this day to the ending of the world,\
But we in it shall be remember\'d;\
We few, we happy few, we band of brothers;\
For he to-day that sheds his blood with me\
Shall be my brother; be he ne\'er so vile,";
    uint8_t output_once[sizeof(plaintext)];
    uint8_t output_chunked[sizeof(plaintext)];

    // one shot encrypting
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    crypt_buffer(context, output_once, plaintext, sizeof(plaintext));
    crypt_context_destroy(context);
    context = NULL;

    // chunked encrypting
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    unsigned chunk1_len = sizeof(plaintext) / 3;
    unsigned chunk2_len = sizeof(plaintext) - chunk1_len;
    crypt_buffer(context, output_chunked, plaintext, chunk1_len);
    crypt_buffer(context, output_chunked + chunk1_len, plaintext + chunk1_len, chunk2_len);

    TEST_ASSERT_EQUAL_HEX8_ARRAY(output_once, output_chunked, sizeof(plaintext));
}

void test_crypt_buffer_in_place(void)
{
    const char *original_plaintext = "A man, a plan, a canal - Panama!";
    size_t len = strlen(original_plaintext);
    
    // mutable buffer for the in-place operation
    uint8_t *buffer = malloc(len);
    TEST_ASSERT_NOT_NULL(buffer);
    memcpy(buffer, original_plaintext, len);
    
    // encrypt the buffer in place
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    crypt_buffer(context, buffer, buffer, len);
    
    // buffer contains the ciphertext
    TEST_ASSERT_NOT_EQUAL(0, memcmp(original_plaintext, buffer, len));

    // decrypt to compare
    crypt_context_destroy(context);
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    crypt_buffer(context, buffer, buffer, len);

    TEST_ASSERT_EQUAL_UINT8_ARRAY(original_plaintext, buffer, len);

    free(buffer);
}

void test_context_reuse_maintains_state(void) {
    const uint8_t plaintext_a[] = "Message A";
    const uint8_t plaintext_b[] = "Message B, which is longer.";
    uint8_t ciphertext_a[sizeof(plaintext_a)];
    uint8_t ciphertext_b[sizeof(plaintext_b)];

    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    // encrypt A
    crypt_buffer(context, ciphertext_a, plaintext_a, sizeof(plaintext_a));
    // encrypt B with the same context
    crypt_buffer(context, ciphertext_b, plaintext_b, sizeof(plaintext_b));

    crypt_context_destroy(context);
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    // decrypt A
    uint8_t decrypted_a[sizeof(plaintext_a)];
    crypt_buffer(context, decrypted_a, ciphertext_a, sizeof(plaintext_a));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(plaintext_a, decrypted_a, sizeof(plaintext_a));

    // decrypt B with the same context
    uint8_t decrypted_b[sizeof(plaintext_b)];
    crypt_buffer(context, decrypted_b, ciphertext_b, sizeof(plaintext_b));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(plaintext_b, decrypted_b, sizeof(plaintext_b));
}

void test_zero_length_call_does_not_change_state(void) {
    const uint8_t test_byte = 0xAA;
    uint8_t out1, out2;

    // encrypt something
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    crypt_buffer(context, &out1, &test_byte, 1);

    // call with a zero input length
    crypt_buffer(context, output, output, 0);

    // encrpyt that byte again
    uint8_t out_after_zero_call;
    crypt_buffer(context, &out_after_zero_call, &test_byte, 1);

    // doing the same now, with a new context, and no zero length call should
    // give the same results
    crypt_context_destroy(context);
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);
    crypt_buffer(context, &out1, &test_byte, 1);
    crypt_buffer(context, &out2, &test_byte, 1);

    TEST_ASSERT_EQUAL_HEX8(out2, out_after_zero_call);
}

#define ASSERT_CODED(c, e)                                                \
    TEST_ASSERT_EQUAL(0, crypt_buffer(context, output, (c), sizeof(c)));  \
    TEST_ASSERT_EQUAL_STRING_LEN((e), (char*)output, sizeof(c))       

void test_crypt_buffer_coded(void)
{
    context = crypt_context_create(key, sizeof(key));
    TEST_ASSERT_NOT_NULL(context);

    const char * expected1 = "Decoding seems to be correct.\n";
    const char * expected2 = "Status should be kept, so different code might yield same decoded string.\n";
    const char * expected3 = "Status should be kept, so different code might yield same decoded string.\n";
    const char * expected4 = "A";
    const char * expected5 = "\nMust work for single characters as well.\n";

    uint8_t coded1[] = {
        0x85, 0xc9, 0x84, 0x80, 0x46, 0x16, 0xaf, 0xca,
        0xc9, 0x81, 0x43, 0xe1, 0xac, 0xdd, 0xcb, 0x81,
        0x45, 0xa9, 0xa3, 0xca, 0xcd, 0x9b, 0x41, 0xfc,
        0xb3, 0xd5, 0x8c, 0x8f, 0x1c, 0x99
    };

    uint8_t coded2[] = {
        0x92, 0xc5, 0x90, 0x8a, 0x43, 0xeb, 0xe1, 0xc1,
        0x9b, 0x6e, 0x4f, 0xf1, 0xa5, 0x93, 0x97, 0x61,
        0x1e, 0xc9, 0xa4, 0xc4, 0x83, 0x2b, 0x62, 0xd4,
        0xae, 0x95, 0x9d, 0x63, 0x20, 0xca, 0xa4, 0xc4,
        0x9e, 0x63, 0x3e, 0x91, 0xa2, 0xd8, 0x99, 0x75,
        0x6e, 0xdb, 0xa8, 0xdf, 0x97, 0x67, 0x72, 0xc2,
        0xa8, 0xdc, 0x6d, 0x72, 0x76, 0xb3, 0xa0, 0xd7,
        0x66, 0x39, 0x3e, 0xa0, 0xa2, 0xd4, 0x61, 0x79,
        0x3a, 0xea, 0xb2, 0xc8, 0x75, 0x76, 0x0c, 0xa8,
        0xef, 0xb7
    };

    uint8_t coded3[] = {
        0x5a, 0x56, 0x07, 0xa0, 0xb4, 0xcd, 0x2b, 0x56,
        0x02, 0xb6, 0xb4, 0xd3, 0x69, 0x08, 0x0c, 0xbb,
        0xe1, 0xab, 0x6a, 0x5b, 0x06, 0xcf, 0xe1, 0xb2,
        0x7e, 0x0e, 0x12, 0x81, 0xa7, 0xa4, 0x76, 0x43,
        0x1f, 0x83, 0xb5, 0xe3, 0x76, 0x5b, 0x1a, 0x97,
        0xe1, 0xa9, 0x7e, 0x50, 0xea, 0x83, 0xe1, 0xbc,
        0x70, 0x5f, 0xea, 0x98, 0xe1, 0xb5, 0x7a, 0x50,
        0xef, 0x21, 0xa5, 0xa2, 0x7e, 0x2f, 0xea, 0x63,
        0xa5, 0xe8, 0x6c, 0x37, 0xe0, 0x62, 0xaf, 0xae,
        0x0f, 0x4c
    };

    uint8_t coded4[] = { 0xd7 };

    uint8_t coded5[] = {
        0x1a, 0x8c, 0xbf, 0x50, 0x3d, 0xba, 0x62, 0xae,
        0xb9, 0x4e, 0x6c, 0xf8, 0x75, 0xb3, 0xec, 0x54,
        0x26, 0xcc, 0x78, 0xad, 0xa8, 0x09, 0x31, 0xce,
        0x45, 0xb3, 0xaf, 0x48, 0x21, 0xcf, 0x5b, 0xb2,
        0xef, 0x4c, 0x2b, 0x8e, 0x59, 0xa4, 0xbc, 0x43,
        0x75, 0xb8
    };
    
    ASSERT_CODED(coded1, expected1);
    ASSERT_CODED(coded2, expected2);
    ASSERT_CODED(coded3, expected3);
    ASSERT_CODED(coded4, expected4);
    ASSERT_CODED(coded5, expected5);
}


int main(void)
{
    UNITY_BEGIN();

    RUN_TEST(test_create_with_null_key);
    RUN_TEST(test_create_with_zero_length_key);
    
    RUN_TEST(test_create_with_valid_key);

    RUN_TEST(test_destroy_null_context_is_safe);

    RUN_TEST(test_crypt_buffer_null_context);
    RUN_TEST(test_crypt_buffer_null_output);
    RUN_TEST(test_crypt_buffer_null_input);
    RUN_TEST(test_crypt_buffer_null_key);
    RUN_TEST(test_crypt_buffer_zero_length);
    RUN_TEST(test_crypt_buffer_streaming);
    RUN_TEST(test_crypt_buffer_single_byte_key);

    RUN_TEST(test_crypt_buffer_coded);

    /**
     * NOTE: I moved the limitation to 256 byte keys to the cli so the
     * library is more extensible
     */
    //RUN_TEST(test_create_with_overly_long_key);
    //RUN_TEST(test_crypt_buffer_max_length_key);

    return UNITY_END();
}
