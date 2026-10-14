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

// Предвычисленные таблицы для t_transform: T[k][b] — результат
// подстановки байта b на позиции k (k = 0..3, от младшего байта к старшему).
// Строятся один раз при старте программы.
static uint32_t T[4][256];

static void build_tables(void) {
    for (int k = 0; k < 4; k++) {
        for (int b = 0; b < 256; b++) {
            uint32_t lo = b & 0x0F;          // младший ниббл байта
            uint32_t hi = (b >> 4) & 0x0F;   // старший ниббл байта

            // Байт k состоит из двух нибблов: S[2k] (младший) и S[2k+1] (старший)
            uint32_t sub_lo = S[2 * k][lo];
            uint32_t sub_hi = S[2 * k + 1][hi];

            // Собираем результат и ставим его на позицию байта k
            T[k][b] = (sub_lo | (sub_hi << 4)) << (8 * k);
        }
    }
}

// Сдвиг влево на 11 бит — две машинные операции
static inline uint32_t rol11(uint32_t x) {
    return (x << 11) | (x >> 21);
}

// Нелинейное преобразование t через предвычисленные таблицы:
// вместо цикла по 8 нибблам — 4 обращения к таблицам по 256 элементов.
static inline uint32_t t_transform(uint32_t x) {
    return T[0][ x        & 0xFF] |
           T[1][(x >>  8) & 0xFF] |
           T[2][(x >> 16) & 0xFF] |
           T[3][(x >> 24) & 0xFF];
}

// Раундовая функция f. Сложение по модулю 2^32 выполняется
// автоматически для uint32_t, отдельная функция add_mod32 не нужна.
static inline uint32_t f_function(uint32_t x, uint32_t key) {
    return rol11(t_transform(x + key));
}

// Генерация раундовых ключей
static void generate_round_keys(const uint32_t keys[8], uint32_t round_keys[32]) {
    for (int i = 0; i < 24; i++) {
        round_keys[i] = keys[i % 8];
    }
    for (int i = 24; i < 32; i++) {
        round_keys[i] = keys[31 - i];
    }
}

// Загрузка 32-битного слова little-endian — сдвиги вместо цикла
static inline uint32_t load_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]        |
           ((uint32_t)p[1] <<  8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

// Сохранение 32-битного слова little-endian — сдвиги вместо цикла
static inline void store_u32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)( v        & 0xFF);
    p[1] = (uint8_t)((v >>  8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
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

// ==================== Работа с текстом ====================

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

// ==================== main ====================

int main(void) {
    build_tables();   // строим таблицы t_transform один раз

    uint32_t keys[8] = {
        0xFFEEDDCC, 0xBBAA9988, 0x77665544, 0x33221100,
        0xF0F1F2F3, 0xF4F5F6F7, 0xF8F9FAFB, 0xFCFDFEFF
    };
    uint32_t round_keys[32];
    generate_round_keys(keys, round_keys);

    const char *message = "Это оптимизированный код студентов группы М102501(73) Беспаловой Анны и Щипакина Максима";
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
