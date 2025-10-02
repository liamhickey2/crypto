#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <getopt.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>

#include "crypt.h"

#define MAX_KEY_LENGTH 256
/** NOTE: common page size */
#define STREAM_BUFFER_LENGTH 4096

/**
 * @brief Print information about how to use the program to standard error.
 * @param[in] invocation The string used to invoke the program, i.e argv[0]
 */
void print_usage(const char * invocation)
{
    fprintf(stderr, "\nUsage: %s [-h] -k <key> | -f <key_file> [-o <output_file>] [<input_file>]\n", invocation);
    fprintf(stderr, "\nVersion: %s %s\n", invocation, crypt_get_version());
    fprintf(stderr, "\nDescription:\n");
    fprintf(stderr, "\nEncrypts or decrypts data. Usable as a “filter” from standard shell, reading continuous data from stdin and emitting output before the input reaches EOF.\n");
    fprintf(stderr, "\nParameters:\n");
    fprintf(stderr, "\t-h: the program shall print usage information on standard error and exit. No other parameters shall be processed nor required when -h is present.\n");
    fprintf(stderr, "\t-k <key>: used to pass the algorithm key in the command line.\n");
    fprintf(stderr, "\t-f <key_file>: used to provide the algorithm key in a file. Keys may be of length k, 1 <= k <= 256.\n");
    fprintf(stderr, "\t-o <output_file>: write the results in <output_file>. Standard output shall be used if this parameter is not provided, or if <output_file> is a dash sign (-).\n");
    fprintf(stderr, "\t<input_file>: read the input from <input_file>. Standard input shall be used if this parameter is not given.\n");
}

/**
 * @brief Converts a hexadecimal string to a byte array.
 * @return The number of bytes converted, or -1 on error.
 * @param[out] dest Output byte array
 * @param[in] dest_len Length of the output array
 * @param[in] src Input char array, it's expected there are two nibbles per
 *  byte, so it's length must be twice the dest array's length. Do not prefix
 *  with '0x'.
 */
int hex_to_bytes(uint8_t * dest, size_t dest_len, const char * src)
{
    size_t src_len = strlen(src);

    if (src_len % 2 != 0)
    {
        return -1; // Hex string must have an even number of digits.
    }
    if (src_len / 2 > dest_len)
    {
        return -1; // Destination buffer is too small.
    }

    for (size_t i = 0; i < src_len; i += 2)
    {
        unsigned int byte;
        if (sscanf(&src[i], "%2x", &byte) != 1)
        {
            return -1; // Invalid hex character.
        }
        dest[i / 2] = (uint8_t) byte;
    }

    return src_len / 2;
}

int main(int argc, char *argv[])
{
    int opt;
    int error_value = 0;

    FILE * input_file = stdin;
    FILE * output_file = stdout;
    struct crypt_context * context = NULL;

    char * key_string = NULL;
    char * key_path = NULL;
    char * output_path = NULL;
    char * input_path = NULL;

    while ((opt = getopt(argc, argv, "hk:f:o:")) != -1)
    {
        switch (opt)
        {
            case 'h':
            {
                print_usage(argv[0]);
                exit(EXIT_SUCCESS);
                break;
            }
            case 'k':
            {
                key_string = optarg;
                break;
            }
            case 'f':
            {
                key_path = optarg;
                break;
            }
            case 'o':
            {
                output_path = optarg;
                break;
            }
            default: /* '?' */
            {
                print_usage(argv[0]);
                exit(EXIT_FAILURE);
            }
        }
    }

    if (optind == argc - 1)
    {
        input_path = argv[optind];
    }
    else if (argc - optind > 1)
    {
        fprintf(stderr, "Error: expected <=1 positional arguments, but got %d", argc - optind);
        print_usage(argv[0]);
        exit(EXIT_FAILURE);
    }
    else
    {
        // use stdin
    }

    bool both_key_params_present = key_string != NULL && key_path != NULL;
    bool neither_key_param_present = key_path == NULL && key_string == NULL;
    if (both_key_params_present || neither_key_param_present)
    {
        fprintf(stderr, "Error: expected exactly one argument specifying the key (-f <file> or -k <key>).\n");
        print_usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    uint8_t key[MAX_KEY_LENGTH];
    unsigned key_length = 0;
    if (key_string)
    {
        key_length = hex_to_bytes(key, MAX_KEY_LENGTH, key_string);

        if (key_length <= 0)
        {
            fprintf(stderr, "Error: Invalid or empty hex key string provided with -k.\n");
            fprintf(stderr, "Info: Do not prefix with \'0x\'. Two characters are expected per hex byte.\n");
            exit(EXIT_FAILURE);
        }
        else if (key_length > MAX_KEY_LENGTH)
        {
            fprintf(stderr, "Error: expected a key length l, where l <= %i", MAX_KEY_LENGTH);
            exit(EXIT_FAILURE);
        }
    }
    else  // -f <key_file>
    {
        FILE * key_file = fopen(key_path, "rb");  /** NOTE: add b for binary (non-POSIX systems) */
        if (key_file == NULL)
        {
            fprintf(stderr, "Error: couldn't open key file at path %s", key_path);
            exit(EXIT_FAILURE);
        }

        key_length = fread(key, 1, MAX_KEY_LENGTH, key_file);
        fclose(key_file);

        if (key_length == 0)
        {
            fprintf(stderr, "Error: couldn't read data from key file at path %s", key_path);
            exit(EXIT_FAILURE);
        }
    }

    if (input_path)
    {
        input_file = fopen(input_path, "rb");
        if (input_file == NULL)
        {
            fprintf(stderr, "Error: couldn't input file file at path %s", input_path);
            goto cleanup;
        }
    }

    if (output_path)
    {
        output_file = fopen(output_path, "wb");
        if (output_file == NULL)
        {
            fprintf(stderr, "Error: couldn't open output file at path %s", output_path);
            goto cleanup;
        }
    }

    if ((context = crypt_context_create(key, key_length)) == NULL)
    {
        fprintf(stderr, "Error: Failed to initialize cryptography context.\n");
        goto cleanup;
    }

    uint8_t input_buffer[STREAM_BUFFER_LENGTH];
    uint8_t output_buffer[STREAM_BUFFER_LENGTH];
    size_t bytes_read;

    while ((bytes_read = fread(input_buffer, 1, STREAM_BUFFER_LENGTH, input_file)) > 0)
    {
        if ((error_value = crypt_buffer(context, output_buffer, input_buffer, bytes_read)) < 0)
        {
            goto cleanup;
        }
        if (fwrite(output_buffer, 1, bytes_read, output_file) != bytes_read)
        {
            error_value = -EIO;
            goto cleanup;
        }
        if (feof(input_buffer))
        {
            break;
        }
    }

cleanup:
    if (context != NULL)
    {
        crypt_context_destroy(context);
    }

    if (input_file != stdin)
    {
        fclose(input_file);
    }

    if (output_file != stdout)
    {
        fclose(output_file);
    }

    if (error_value != EXIT_SUCCESS)
    {
        fprintf(stderr, "Error: encountered during crypt operations, %s", strerror(-error_value));
        exit(EXIT_FAILURE);
    }

    exit(EXIT_SUCCESS);
}