#!/bin/bash

set -e

# Colors for output
green='\033[0;32m'
red='\033[0;31m'
nc='\033[0m'

pass() { echo -e "${green}PASS${nc}: $1"; }
fail() { echo -e "${red}FAIL${nc}: $1"; }

# 1. Round-trip test (encrypt then decrypt)
echo "hello world" > plain.txt
./crypt -k 001122334455 -o cipher.bin plain.txt
./crypt -k 001122334455 cipher.bin > decrypted.txt
if diff plain.txt decrypted.txt > /dev/null; then
    pass "Round-trip encryption/decryption matches original."
else
    fail "Round-trip encryption/decryption does NOT match original."
fi

# 2. Test as a filter with pipes
if echo "test" | ./crypt -k 001122334455 | ./crypt -k 001122334455 | grep -q "test"; then
    pass "CLI works as a filter with pipes."
else
    fail "CLI filter with pipes failed."
fi

# 3. Test error handling: missing arguments
if ./crypt 2>&1 | grep -qi usage; then
    pass "Missing arguments shows usage."
else
    fail "Missing arguments did not show usage."
fi

# 4. Test error handling: missing key file
if ./crypt -f doesnotexist 2>&1 | grep -qi "couldn't open key file"; then
    pass "Missing key file error handled."
else
    fail "Missing key file error not handled."
fi

# 5. Test with a key file
echo -n -e '\x01\x02\x03\x04\x05\x06' > keyfile
./crypt -f keyfile plain.txt > out.bin
./crypt -f keyfile out.bin > out2.txt
if diff plain.txt out2.txt > /dev/null; then
    pass "Key file round-trip matches original."
else
    fail "Key file round-trip does NOT match original."
fi

# Cleanup
test -f plain.txt && rm plain.txt
test -f cipher.bin && rm cipher.bin
test -f decrypted.txt && rm decrypted.txt
test -f keyfile && rm keyfile
test -f out.bin && rm out.bin
test -f out2.txt && rm out2.txt

echo "All CLI tests completed."
