#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "quirewise/pdf_view/pdf_view.h"

static int failures;

static void check(int condition, const char *message) {
    if (!condition) {
        ++failures;
        fprintf(stderr, "pdf_view_test: %s\n", message);
    }
}

static const char *data_dir(void) {
    const char *dir = getenv("QW_PDF_VIEW_DATA_DIR");
    return dir != NULL ? dir : ".";
}

static unsigned char *read_fixture(const char *name, size_t *out_size) {
    char path[1024];
    FILE *file;
    long length;
    unsigned char *data;

    snprintf(path, sizeof(path), "%s/%s", data_dir(), name);
    file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return NULL;
    }
    length = ftell(file);
    if (length <= 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        return NULL;
    }
    data = (unsigned char *)malloc((size_t)length);
    if (data == NULL || fread(data, 1u, (size_t)length, file) != (size_t)length) {
        free(data);
        fclose(file);
        return NULL;
    }
    fclose(file);
    *out_size = (size_t)length;
    return data;
}

static void test_geometry(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cropbox.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwError error;
    QwPdfViewPageInfo info;

    check(bytes != NULL, "cropbox fixture present");
    if (bytes == NULL) return;
    qw_error_clear(&error);
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, &error) ==
              QW_STATUS_OK,
          "cropbox opens");
    free(bytes);
    check(doc != NULL, "cropbox handle");
    if (doc == NULL) return;
    check(qw_pdf_view_page_count(doc) == 1u, "cropbox page count");
    check(qw_pdf_view_lock_state(doc) == QW_PDF_VIEW_UNLOCKED,
          "cropbox unlocked");
    memset(&info, 0, sizeof(info));
    check(qw_pdf_view_page_info(doc, 0u, &info) == QW_STATUS_OK,
          "cropbox page info");
    check(info.index == 0u, "cropbox index");
    check(info.media_box.x0 == 0.0 && info.media_box.y0 == 0.0 &&
              info.media_box.x1 == 16.0 && info.media_box.y1 == 8.0,
          "cropbox media box");
    check(info.has_crop_box == 1, "cropbox has crop box");
    check(info.crop_box.x0 == 4.0 && info.crop_box.y0 == 2.0 &&
              info.crop_box.x1 == 12.0 && info.crop_box.y1 == 6.0,
          "cropbox crop box");
    check(info.rotation == 0, "cropbox rotation");
    check(info.width == 8.0 && info.height == 4.0, "cropbox size");
    check(info.user_unit == 1.0, "cropbox user unit");
    check(qw_pdf_view_page_info(doc, 1u, &info) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "out-of-range page rejected");
    qw_pdf_view_close(doc);
}

static void test_rotation(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("rotated.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageInfo info;
    QwError error;

    check(bytes != NULL, "rotated fixture present");
    if (bytes == NULL) return;
    qw_error_clear(&error);
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, &error) ==
              QW_STATUS_OK,
          "rotated opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_page_info(doc, 0u, &info) == QW_STATUS_OK,
          "rotated page info");
    check(info.rotation == 90, "rotation normalized to 90");
    check(info.width == 100.0 && info.height == 200.0,
          "swapped width/height");
    qw_pdf_view_close(doc);
}

static void test_encryption(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("encrypted-rc4.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwError error;
    QwPdfViewPageInfo info;

    check(bytes != NULL, "encrypted fixture present");
    if (bytes == NULL) return;
    qw_error_clear(&error);
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, &error) ==
              QW_STATUS_OK,
          "encrypted document opens as a handle");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_lock_state(doc) == QW_PDF_VIEW_LOCKED,
          "encrypted starts locked");
    check(qw_pdf_view_page_info(doc, 0u, &info) == QW_STATUS_ERR_SECURITY,
          "page info denied while locked");

    qw_error_clear(&error);
    check(qw_pdf_view_unlock(doc, "wrong", &error) == QW_STATUS_ERR_SECURITY,
          "wrong password rejected");
    check(qw_pdf_view_lock_state(doc) == QW_PDF_VIEW_WRONG_PASSWORD,
          "state is wrong-password");
    check(error.status == QW_STATUS_ERR_SECURITY, "wrong-password error set");

    check(qw_pdf_view_unlock(doc, "secret", &error) == QW_STATUS_OK,
          "correct password unlocks");
    check(qw_pdf_view_lock_state(doc) == QW_PDF_VIEW_UNLOCKED,
          "state is unlocked");
    check(qw_pdf_view_page_count(doc) == 1u, "encrypted page count");
    check(qw_pdf_view_page_info(doc, 0u, &info) == QW_STATUS_OK,
          "page info after unlock");
    check(info.width == 595.0 && info.height == 842.0, "encrypted page size");
    check(qw_pdf_view_unlock(doc, NULL, &error) == QW_STATUS_OK,
          "unlock is idempotent when already open");
    qw_pdf_view_close(doc);
}

static void test_file_and_errors(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwError error;
    static const unsigned char bogus[] = "not a pdf stream";
    QwPdfViewPageInfo info;

    snprintf(path, sizeof(path), "%s/cropbox.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "open_file succeeds");
    check(doc != NULL && qw_pdf_view_page_count(doc) == 1u,
          "open_file page count");
    qw_pdf_view_close(doc);

    check(qw_pdf_view_open_file("no/such/file.pdf", NULL, &doc, NULL) !=
              QW_STATUS_OK,
          "missing file rejected");
    check(doc == NULL, "failed open leaves no handle");

    check(qw_pdf_view_open_memory(bogus, sizeof(bogus) - 1u, NULL, &doc,
                                  &error) != QW_STATUS_OK,
          "bogus bytes rejected");
    check(qw_pdf_view_open_memory(NULL, 0u, NULL, &doc, NULL) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "null input rejected");

    qw_pdf_view_close(NULL);
    check(qw_pdf_view_page_info(NULL, 0u, &info) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "null handle rejected");
    check(qw_pdf_view_page_count(NULL) == 0u, "null page count");
    check(qw_pdf_view_abi_version() == QUIREWISE_PDF_VIEW_ABI_VERSION,
          "abi version");
}

int main(void) {
    test_geometry();
    test_rotation();
    test_encryption();
    test_file_and_errors();
    if (failures != 0) {
        fprintf(stderr, "pdf_view_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("pdf_view_test: all checks passed");
    return 0;
}
