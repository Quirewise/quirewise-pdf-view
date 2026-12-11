/*
 * Deterministic mutation smoke test for the view handle: truncate and flip
 * bits in a valid fixture, then drive the read-only APIs. The test does not
 * assert on specific error codes beyond "the library returns, does not crash,
 * and every snapshot it hands out can be released".
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "quirewise/pdf_view/pdf_view.h"

#define FUZZ_SEED UINT32_C(0x9e3779b9)
#define FUZZ_RUNS 80u

static uint32_t rng_state = FUZZ_SEED;

static uint32_t next_random(void) {
    uint32_t value = rng_state;
    value ^= value << 13u;
    value ^= value >> 17u;
    value ^= value << 5u;
    rng_state = value;
    return value;
}

static unsigned char *read_file(const char *path, size_t *out_size) {
    FILE *file = fopen(path, "rb");
    unsigned char *data;
    long length;
    if (file == NULL) return NULL;
    if (fseek(file, 0, SEEK_END) != 0) { fclose(file); return NULL; }
    length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) { fclose(file); return NULL; }
    data = (unsigned char *)malloc((size_t)length);
    if (data == NULL) { fclose(file); return NULL; }
    if (fread(data, 1u, (size_t)length, file) != (size_t)length) {
        free(data); fclose(file); return NULL;
    }
    fclose(file);
    *out_size = (size_t)length;
    return data;
}

static size_t mutate(const unsigned char *seed, size_t seed_size,
                     unsigned char *buffer, size_t capacity) {
    size_t length = seed_size > capacity ? capacity : seed_size;
    unsigned int flips = 1u + next_random() % 4u;
    size_t index;
    memcpy(buffer, seed, length);
    if (next_random() % 8u == 0u && length > 1u) {
        length = 1u + next_random() % length;
    }
    for (index = 0u; index < flips && length > 0u; ++index) {
        size_t position = next_random() % length;
        buffer[position] = (unsigned char)(buffer[position] ^
                                           (unsigned char)(1u << (next_random() % 8u)));
    }
    return length;
}

static void exercise_page(const QwPdfViewDoc *doc, size_t index) {
    QwPdfViewPageInfo info;
    QwPdfViewPageText text;
    QwPdfViewPageImages images;
    QwPdfViewPageAnnotations annotations;
    QwPdfViewCharQuad *quads = NULL;
    size_t count = 0u;

    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    (void)qw_pdf_view_page_info(doc, index, &info);

    memset(&text, 0, sizeof(text));
    text.struct_size = sizeof(text);
    if (qw_pdf_view_page_text((QwPdfViewDoc *)doc, index, &text) ==
        QW_STATUS_OK) {
        qw_pdf_view_page_text_free(&text);
    }

    if (qw_pdf_view_page_char_quads(doc, index, &quads, &count) ==
        QW_STATUS_OK) {
        free(quads);
    }

    memset(&images, 0, sizeof(images));
    images.struct_size = sizeof(images);
    if (qw_pdf_view_page_images((QwPdfViewDoc *)doc, index, &images) ==
        QW_STATUS_OK) {
        qw_pdf_view_page_images_free(&images);
    }

    memset(&annotations, 0, sizeof(annotations));
    annotations.struct_size = sizeof(annotations);
    if (qw_pdf_view_page_annotations(doc, index, &annotations) ==
        QW_STATUS_OK) {
        qw_pdf_view_page_annotations_free(&annotations);
    }
}

static int exercise(const unsigned char *seed, size_t seed_size,
                    const char *label) {
    unsigned char *buffer = (unsigned char *)malloc(seed_size + 64u);
    size_t ok = 0u;
    size_t rejected = 0u;
    size_t run;
    if (buffer == NULL) return 1;
    for (run = 0u; run < FUZZ_RUNS; ++run) {
        QwPdfViewDoc *doc = NULL;
        size_t size = mutate(seed, seed_size, buffer, seed_size + 64u);
        if (qw_pdf_view_open_memory(buffer, size, NULL, &doc, NULL) ==
            QW_STATUS_OK) {
            size_t pages = qw_pdf_view_page_count(doc);
            size_t page;
            ++ok;
            for (page = 0u; page < pages && page < 4u; ++page) {
                exercise_page(doc, page);
            }
            qw_pdf_view_close(doc);
        } else {
            ++rejected;
        }
    }
    free(buffer);
    printf("%s: %zu opened, %zu rejected\n", label, ok, rejected);
    return 0;
}

int main(void) {
    const char *dir = getenv("QW_PDF_VIEW_DATA_DIR");
    const char *names[] = {"text-lines.pdf", "annot-square.pdf",
                           "cropbox.pdf"};
    char path[1024];
    size_t i;
    int opened = 0;

    if (dir == NULL) dir = "tests/data/pdf";
    for (i = 0u; i < sizeof(names) / sizeof(names[0]); ++i) {
        size_t size = 0u;
        unsigned char *data;
        snprintf(path, sizeof(path), "%s/%s", dir, names[i]);
        data = read_file(path, &size);
        if (data == NULL) {
            fprintf(stderr, "pdf_view_fuzz_smoke: missing %s\n", path);
            return 1;
        }
        if (exercise(data, size, names[i]) != 0) {
            free(data);
            return 1;
        }
        free(data);
        ++opened;
    }
    printf("pdf_view_fuzz_smoke: %d seed(s) ok\n", opened);
    return 0;
}
