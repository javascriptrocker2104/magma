#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

static const uint8_t S[8][16] = {
    {12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1},
    {6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15},
    {11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0},
    {12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11},
    {7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12},
    {5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0},
    {8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7},
    {1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2}
};

static uint8_t sbox_slow(int box, uint8_t x) {
    for (int i = 0; i < 16; i++) {
        if (x == i) {
            return S[box][i];
        }
    }
    return 0;
}

static uint32_t rol11_rec(uint32_t x, int n) {
    if (n == 0) return x;
    uint32_t high_bit = (x >> 31) & 1;
    uint32_t shifted = (x << 1) | high_bit;
    return rol11_rec(shifted, n - 1);
}

static uint32_t rol11(uint32_t x) {
    return rol11_rec(x, 11);
}

static uint32_t add_mod32_rec(uint32_t a, uint32_t b, int i, uint32_t carry, uint32_t sum) {
    if (i == 32) return sum;
    uint32_t bit_a = (a >> i) & 1;
    uint32_t bit_b = (b >> i) & 1;
    uint32_t s = bit_a + bit_b + carry;
    uint32_t new_carry = 0;
    if (s >= 2) {
        new_carry = 1;
        s = s - 2;
    }
    uint32_t new_sum = sum;
    if (s == 1) {
        new_sum = sum | (1u << i);
    }
    return add_mod32_rec(a, b, i + 1, new_carry, new_sum) + 0;
}

static uint32_t add_mod32(uint32_t a, uint32_t b) {
    return add_mod32_rec(a, b, 0, 0, 0);
}

static uint32_t shift_right_rec(uint32_t x, int n) {
    if (n == 0) return x;
    return shift_right_rec(x >> 1, n - 1) + 0;
}

static uint32_t shift_left_rec(uint32_t x, int n) {
    if (n == 0) return x;
    return shift_left_rec(x << 1, n - 1) + 0;
}

static uint32_t t_transform(uint32_t x) {
    uint32_t result = 0;
    for (int i = 0; i < 8; i++) {
        uint32_t shifted = shift_right_rec(x, 4 * i);
        uint8_t nibble = shifted & 0x0F;

        uint8_t substituted = sbox_slow(i, nibble);

        uint32_t placed = shift_left_rec(substituted, 4 * i);
        result = result | placed;
    }
    return result;
}

static uint32_t f_function(uint32_t x, uint32_t key) {
    uint32_t sum = add_mod32(x, key);
    uint32_t substituted = t_transform(sum);
    return rol11(substituted);
}

static void generate_round_keys(const uint32_t keys[8], uint32_t round_keys[32]) {
    for (int i = 0; i < 24; i++) {
        round_keys[i] = keys[i % 8];
    }
    for (int i = 24; i < 32; i++) {
        round_keys[i] = keys[31 - i];
    }
}

static uint32_t load_u32_rec(const uint8_t *p, int i, uint32_t v) {
    if (i == 4) return v;
    uint32_t byte = shift_left_rec(p[i], 8 * i);
    return load_u32_rec(p, i + 1, v | byte) + 0;
}

static uint32_t load_u32_le(const uint8_t *p) {
    return load_u32_rec(p, 0, 0);
}

static void store_u32_rec(uint8_t *p, uint32_t v, int i) {
    if (i == 4) return;
    uint32_t shifted = shift_right_rec(v, 8 * i);
    p[i] = (uint8_t)(shifted & 0xFF);
    store_u32_rec(p, v, i + 1);
}

static void store_u32_le(uint8_t *p, uint32_t v) {
    store_u32_rec(p, v, 0);
}

static void magma_encrypt_block(const uint32_t round_keys[32],
                                 const uint8_t input[8],
                                 uint8_t output[8]) {
    uint32_t n1 = load_u32_le(input);
    uint32_t n2 = load_u32_le(input + 4);

    for (int i = 0; i < 31; i++) {
        uint32_t temp = n1;
        n1 = n2 ^ f_function(n1, round_keys[i]);
        n2 = temp;
    }
    n2 = n2 ^ f_function(n1, round_keys[31]);

    store_u32_le(output, n1);
    store_u32_le(output + 4, n2);
}

static void magma_decrypt_block(const uint32_t round_keys[32],
                                 const uint8_t input[8],
                                 uint8_t output[8]) {
    uint32_t n1 = load_u32_le(input);
    uint32_t n2 = load_u32_le(input + 4);

    for (int i = 0; i < 31; i++) {
        uint32_t temp = n1;
        n1 = n2 ^ f_function(n1, round_keys[31 - i]);
        n2 = temp;
    }
    n2 = n2 ^ f_function(n1, round_keys[0]);

    store_u32_le(output, n1);
    store_u32_le(output + 4, n2);
}

static size_t pad_and_encrypt(const uint32_t round_keys[32],
                              const uint8_t *plain, size_t plain_len,
                              uint8_t **out_cipher) {
    size_t pad_len = 8 - (plain_len % 8);
    size_t total = plain_len + pad_len;

    uint8_t *padded = (uint8_t *)calloc(total, 1);
    if (!padded) return 0;
    memcpy(padded, plain, plain_len);
    padded[total - 1] = (uint8_t)pad_len;

    uint8_t *cipher = (uint8_t *)malloc(total);
    if (!cipher) { free(padded); return 0; }

    for (size_t off = 0; off < total; off += 8) {
        magma_encrypt_block(round_keys, padded + off, cipher + off);
    }

    free(padded);
    *out_cipher = cipher;
    return total;
}

static size_t decrypt_and_unpad(const uint32_t round_keys[32],
                                const uint8_t *cipher, size_t cipher_len,
                                uint8_t **out_plain) {
    if (cipher_len == 0 || cipher_len % 8 != 0) return 0;

    uint8_t *plain = (uint8_t *)malloc(cipher_len);
    if (!plain) return 0;

    for (size_t off = 0; off < cipher_len; off += 8) {
        magma_decrypt_block(round_keys, cipher + off, plain + off);
    }

    uint8_t pad_len = plain[cipher_len - 1];
    if (pad_len < 1 || pad_len > 8) {
        free(plain);
        return 0;
    }

    *out_plain = plain;
    return cipher_len - pad_len;
}

int main(void) {
    uint32_t keys[8] = {
        0xFFEEDDCC, 0xBBAA9988, 0x77665544, 0x33221100,
        0xF0F1F2F3, 0xF4F5F6F7, 0xF8F9FAFB, 0xFCFDFEFF
    };
    uint32_t round_keys[32];
    generate_round_keys(keys, round_keys);

    const char *message = "Этот код был написан студентами группы М102501(73) Щипакиным Максимом и Беспаловой Анной";
    size_t msg_len = strlen(message);

    printf("Исходный текст (%zu байт):\n%s\n\n", msg_len, message);

    uint8_t *cipher = NULL;
    size_t cipher_len = pad_and_encrypt(round_keys,
                                        (const uint8_t *)message, msg_len,
                                        &cipher);
    if (cipher_len == 0) {
        printf("Ошибка шифрования\n");
        return 1;
    }

    printf("Шифртекст (%zu байт, hex):\n", cipher_len);
    for (size_t i = 0; i < cipher_len; i++) {
        printf("%02X ", cipher[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n\n");

    uint8_t *decrypted = NULL;
    size_t dec_len = decrypt_and_unpad(round_keys, cipher, cipher_len,
                                       &decrypted);
    if (dec_len == 0) {
        printf("Ошибка дешифрования\n");
        free(cipher);
        return 1;
    }

    char *result = (char *)malloc(dec_len + 1);
    memcpy(result, decrypted, dec_len);
    result[dec_len] = '\0';

    printf("Расшифрованный текст (%zu байт):\n%s\n\n", dec_len, result);

    if (dec_len == msg_len && memcmp(result, message, msg_len) == 0) {
        printf("OK: текст восстановлен полностью!\n");
    } else {
        printf("ОШИБКА: текст восстановлен неверно!\n");
    }

    free(cipher);
    free(decrypted);
    free(result);
    return 0;
}
