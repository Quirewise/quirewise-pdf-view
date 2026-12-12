#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#else
#include <pthread.h>
#endif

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


static void test_text_layer(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cff-text.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageText text;
    char joined[256];
    size_t joined_length = 0;
    size_t i;
    size_t last_line = 0;

    check(bytes != NULL, "text fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "text document opens");
    free(bytes);
    if (doc == NULL) return;
    joined[0] = '\0';
    memset(&text, 0, sizeof(text));
    check(qw_pdf_view_page_text(doc, 0u, &text) == QW_STATUS_OK,
          "page text extracts");
    check(text.run_count > 0u, "page has runs");
    for (i = 0u; i < text.run_count; ++i) {
        const QwPdfViewRun *run = &text.runs[i];
        check(run->bbox.x1 >= run->bbox.x0 && run->bbox.y1 >= run->bbox.y0,
              "run bbox is ordered");
        check(run->line_id <= i, "line ids are monotonically assigned");
        if (i > 0u) {
            check(text.runs[i - 1].line_id <= run->line_id,
                  "line ids never go backwards");
        }
        last_line = run->line_id;
        if (run->text != NULL) {
            size_t length = strlen(run->text);
            if (joined_length + length < sizeof(joined)) {
                memcpy(joined + joined_length, run->text, length);
                joined_length += length;
                joined[joined_length] = '\0';
            }
        }
    }
    check(strstr(joined, "A") != NULL && strstr(joined, "B") != NULL,
          "text content survives extraction");
    (void)last_line;
    qw_pdf_view_page_text_free(&text);
    check(text.runs == NULL && text.run_count == 0u,
          "free clears the snapshot");
    qw_pdf_view_page_text_free(NULL);
    check(qw_pdf_view_page_text(doc, 1u, &text) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "out-of-range page text rejected");
    qw_pdf_view_close(doc);
}

static void test_action_mapping(void) {
    QwError error;

    check(qw_pdf_view_status_action(QW_STATUS_OK) == QW_PDF_VIEW_ACTION_NONE,
          "ok maps to none");
    check(qw_pdf_view_status_action(QW_STATUS_ERR_SECURITY) ==
              QW_PDF_VIEW_ACTION_PROMPT_PASSWORD,
          "security maps to password prompt");
    check(qw_pdf_view_status_action(QW_STATUS_ERR_FORMAT) ==
              QW_PDF_VIEW_ACTION_REPAIR,
          "format maps to repair");
    check(qw_pdf_view_status_action(QW_STATUS_ERR_OUT_OF_MEMORY) ==
              QW_PDF_VIEW_ACTION_RETRY,
          "out of memory maps to retry");
    check(qw_pdf_view_status_action(QW_STATUS_ERR_UNSUPPORTED) ==
              QW_PDF_VIEW_ACTION_REJECT,
          "unsupported maps to reject");
    check(qw_pdf_view_status_action(QW_STATUS_ERR_INTERNAL) ==
              QW_PDF_VIEW_ACTION_FAIL,
          "internal maps to fail");
    check(qw_pdf_view_error_action(NULL) == QW_PDF_VIEW_ACTION_NONE,
          "null error maps to none");
    qw_error_clear(&error);
    qw_error_set(&error, QW_STATUS_ERR_SECURITY, "pdf/wrong_password", "x");
    check(qw_pdf_view_error_action(&error) ==
              QW_PDF_VIEW_ACTION_PROMPT_PASSWORD,
          "wrong-password code maps to password prompt");
    qw_error_set(&error, QW_STATUS_ERR_FORMAT, "pdf/xref_corrupt", "x");
    check(qw_pdf_view_error_action(&error) == QW_PDF_VIEW_ACTION_REPAIR,
          "xref code maps to repair");
}


static void test_image_blobs(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("image-dct-decode.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageImages images;
    size_t i;
    int saw_jpeg = 0;
    int saw_gray = 0;

    check(bytes != NULL, "image fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "image document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&images, 0, sizeof(images));
    check(qw_pdf_view_page_images(doc, 0u, &images) == QW_STATUS_OK,
          "page images enumerate");
    check(images.count > 0u, "page has image blobs");
    for (i = 0u; i < images.count; ++i) {
        const QwPdfViewImage *image = &images.items[i];
        check(image->name != NULL && image->media_type != NULL,
              "image metadata present");
        check(image->data != NULL && image->size > 0u, "image payload present");
        check(image->width > 0u && image->height > 0u, "image dimensions");
        if (strcmp(image->media_type, "image/jpeg") == 0) {
            saw_jpeg = 1;
            check(image->is_encoded == 1, "jpeg payload stays encoded");
        }
    }
    qw_pdf_view_page_images_free(&images);
    check(images.items == NULL && images.count == 0u,
          "image free clears the snapshot");
    qw_pdf_view_page_images_free(NULL);
    qw_pdf_view_close(doc);

    bytes = read_fixture("image-calgray.pdf", &size);
    check(bytes != NULL, "raw image fixture present");
    if (bytes == NULL) return;
    doc = NULL;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "raw image document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&images, 0, sizeof(images));
    check(qw_pdf_view_page_images(doc, 0u, &images) == QW_STATUS_OK,
          "raw page images enumerate");
    for (i = 0u; i < images.count; ++i) {
        /* CalGray with an explicit gamma is converted to RGB, plain gray
         * samples stay single channel. */
        if (images.items[i].is_encoded == 0 &&
            (images.items[i].color_components == 1 ||
             images.items[i].color_components == 3)) {
            saw_gray = 1;
        }
    }
    check(saw_gray, "grayscale samples are decoded, not re-encoded");
    qw_pdf_view_page_images_free(&images);
    qw_pdf_view_close(doc);
    (void)saw_jpeg;
}


static void test_fonts(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cff-text.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageFonts fonts;
    size_t i;
    int named = 0;

    check(bytes != NULL, "font fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "font document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&fonts, 0, sizeof(fonts));
    check(qw_pdf_view_page_fonts(doc, 0u, &fonts) == QW_STATUS_OK,
          "page fonts enumerate");
    check(fonts.count > 0u, "page has fonts");
    for (i = 0u; i < fonts.count; ++i) {
        const QwPdfViewFont *font = &fonts.items[i];
        check(font->subtype != NULL, "font subtype present");
        check(font->bbox.x1 >= font->bbox.x0 && font->bbox.y1 >= font->bbox.y0,
              "font bbox is ordered");
        if (font->name != NULL) {
            ++named;
        }
    }
    check(named > 0, "at least one font is named");
    if (fonts.count > 0u && fonts.items[0].name != NULL) {
        QwPdfViewFontProgram program;
        memset(&program, 0, sizeof(program));
        check(qw_pdf_view_font_program(doc, 0u, fonts.items[0].name,
                                       &program) == QW_STATUS_OK,
              "font program is available");
        check(program.size > 0u, "font program has bytes");
        check(program.size > 0u, "font program has bytes");
        check(program.is_cff == 1, "CFF program is flagged");
        {
            uint16_t advance = 0u;
            check(qw_pdf_view_font_advance(doc, 0u, fonts.items[0].name, 'A',
                                           &advance) == QW_STATUS_OK,
                  "font advance is available");
            check(advance > 0u && advance < 2000u, "font advance is sane");
        }
    }
    qw_pdf_view_page_fonts_free(&fonts);
    check(fonts.items == NULL && fonts.count == 0u, "font free clears");
    qw_pdf_view_page_fonts_free(NULL);
    qw_pdf_view_close(doc);
}

static void test_budget(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cropbox.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewOptions options;
    QwPdfViewPageText text;
    QwPdfViewPageFonts fonts;
    QwPdfViewPageImages images;

    check(bytes != NULL, "budget fixture present");
    if (bytes == NULL) return;
    qw_pdf_view_options_init(&options);
    options.limits.max_bytes = 100u;
    check(qw_pdf_view_open_memory(bytes, size, &options, &doc, NULL) ==
              QW_STATUS_ERR_RESOURCE_LIMIT,
          "max_bytes rejects an oversized input");
    check(doc == NULL, "rejected open returns no handle");
    free(bytes);

    bytes = read_fixture("cff-text.pdf", &size);
    check(bytes != NULL, "budget text fixture present");
    if (bytes == NULL) return;
    doc = NULL;
    qw_pdf_view_options_init(&options);
    options.limits.max_memory = 64u;
    check(qw_pdf_view_open_memory(bytes, size, &options, &doc, NULL) ==
              QW_STATUS_OK,
          "small memory budget still opens the text document");
    free(bytes);
    if (doc != NULL) {
        memset(&text, 0, sizeof(text));
        memset(&fonts, 0, sizeof(fonts));
        check(qw_pdf_view_page_text(doc, 0u, &text) ==
                  QW_STATUS_ERR_RESOURCE_LIMIT,
              "text snapshot respects the handle budget");
        check(qw_pdf_view_page_fonts(doc, 0u, &fonts) ==
                  QW_STATUS_ERR_RESOURCE_LIMIT,
              "font snapshot respects the handle budget");
        qw_pdf_view_close(doc);
    }

    bytes = read_fixture("image-dct-decode.pdf", &size);
    check(bytes != NULL, "budget image fixture present");
    if (bytes == NULL) return;
    doc = NULL;
    qw_pdf_view_options_init(&options);
    options.limits.max_memory = 64u;
    check(qw_pdf_view_open_memory(bytes, size, &options, &doc, NULL) ==
              QW_STATUS_OK,
          "small memory budget still opens the image document");
    free(bytes);
    if (doc != NULL) {
        memset(&images, 0, sizeof(images));
        check(qw_pdf_view_page_images(doc, 0u, &images) ==
                  QW_STATUS_ERR_RESOURCE_LIMIT,
              "image snapshot respects the handle budget");
        qw_pdf_view_close(doc);
    }
}


static void test_page_content(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cff-text.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    const uint8_t *content = NULL;
    size_t content_size = 0;

    check(bytes != NULL, "content fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "content document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_page_content(doc, 0u, &content, &content_size) ==
              QW_STATUS_OK,
          "page content accessor");
    check(content != NULL && content_size > 0u, "content stream present");
    check(qw_pdf_view_page_content(doc, 1u, &content, &content_size) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "out-of-range content rejected");
    qw_pdf_view_close(doc);
}


static void test_text_width(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("cff-text.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    double width = 0.0;

    check(bytes != NULL, "width fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "width document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_text_width(doc, 0u, "F1", 40.0,
                                 (const uint8_t *)"AB", 2u, &width) ==
              QW_STATUS_OK,
          "measured width");
    check(width > 68.0 && width < 69.5,
          "AB at 40pt is about (874+847)/1000*40");
    width = 0.0;
    check(qw_pdf_view_text_width(doc, 0u, "NoSuchFont", 12.0,
                                 (const uint8_t *)"A", 1u, &width) ==
              QW_STATUS_ERR_UNSUPPORTED,
          "unknown font is unsupported");
    check(qw_pdf_view_text_width(doc, 0u, "F1", 12.0, NULL, 1u, &width) ==
              QW_STATUS_ERR_INVALID_ARGUMENT,
          "null bytes rejected");
    qw_pdf_view_close(doc);
}


static void test_form_xobjects(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("form-rect.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageForms forms;

    check(bytes != NULL, "form fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "form document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&forms, 0, sizeof(forms));
    check(qw_pdf_view_page_forms(doc, 0u, &forms) == QW_STATUS_OK,
          "page forms enumerate");
    check(forms.count == 1u, "one form");
    if (forms.count == 1u) {
        const QwPdfViewForm *form = &forms.items[0];
        check(form->name != NULL && strcmp(form->name, "Fm0") == 0,
              "form name");
        check(form->content != NULL && form->content_size > 4u,
              "form content decoded");
        check(memcmp(form->content, "0 0 10 10 re", 11u) == 0,
              "form content body");
        check(form->has_matrix == 0, "default form matrix");
        check(form->bbox.x1 == 10.0 && form->bbox.y1 == 10.0, "form bbox");
    }
    qw_pdf_view_page_forms_free(&forms);
    check(forms.items == NULL && forms.count == 0u, "form free clears");
    qw_pdf_view_close(doc);
}


static void test_scoped_resources(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("form-text.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *page_scope = NULL;
    QwPdfViewScope *form_scope = NULL;
    double width = 0.0;

    check(bytes != NULL, "form-text fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "form-text opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &page_scope) == QW_STATUS_OK,
          "page scope");
    check(qw_pdf_view_text_width_in_scope(doc, page_scope, "F1", 12.0,
                                          (const uint8_t *)"AB", 2u,
                                          &width) ==
              QW_STATUS_ERR_UNSUPPORTED,
          "page scope has no F1");
    check(qw_pdf_view_scope_form(doc, 0u, page_scope, "Fm0", &form_scope) ==
              QW_STATUS_OK,
          "form scope");
    check(qw_pdf_view_text_width_in_scope(doc, form_scope, "F1", 12.0,
                                          (const uint8_t *)"AB", 2u,
                                          &width) == QW_STATUS_OK,
          "form scope resolves F1");
    check(width > 15.5 && width < 15.7, "AB at 12pt is (600+700)/1000*12");
    qw_pdf_view_scope_free(form_scope);
    qw_pdf_view_scope_free(page_scope);

    {
        unsigned char *img_bytes;
        size_t img_size = 0;
        QwPdfViewDoc *img_doc = NULL;
        QwPdfViewScope *img_scope = NULL;
        QwPdfViewPageImages images;
        QwPdfViewImage single;

        img_bytes = read_fixture("image-dct-decode.pdf", &img_size);
        check(img_bytes != NULL, "image fixture present");
        if (img_bytes != NULL) {
            check(qw_pdf_view_open_memory(img_bytes, img_size, NULL, &img_doc,
                                          NULL) == QW_STATUS_OK,
                  "image doc opens");
            free(img_bytes);
            if (img_doc != NULL) {
                check(qw_pdf_view_scope_page(img_doc, 0u, &img_scope) ==
                          QW_STATUS_OK,
                      "image page scope");
                memset(&images, 0, sizeof(images));
                check(qw_pdf_view_page_images(img_doc, 0u, &images) ==
                          QW_STATUS_OK && images.count > 0u,
                      "page images");
                if (images.count > 0u) {
                    memset(&single, 0, sizeof(single));
                    check(qw_pdf_view_image_in_scope(
                              img_doc, img_scope, images.items[0].name,
                              &single) == QW_STATUS_OK,
                          "single image lookup");
                    check(single.size == images.items[0].size,
                          "single image payload matches");
                    qw_pdf_view_image_free(&single);
                }
                qw_pdf_view_page_images_free(&images);
                qw_pdf_view_scope_free(img_scope);
                qw_pdf_view_close(img_doc);
            }
        }
    }
    qw_pdf_view_close(doc);
}

static void test_annotations(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("annot-square.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageAnnotations annots;

    check(bytes != NULL, "annot fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "annot document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&annots, 0, sizeof(annots));
    check(qw_pdf_view_page_annotations(doc, 0u, &annots) == QW_STATUS_OK,
          "annotations enumerate");
    check(annots.count == 1u, "one annotation");
    if (annots.count == 1u) {
        const QwPdfViewAnnotation *a = &annots.items[0];
        check(a->subtype != NULL && strcmp(a->subtype, "Square") == 0,
              "annotation subtype");
        check(a->rect.x0 == 50.0 && a->rect.y1 == 100.0, "annotation rect");
        check(a->has_appearance == 1, "appearance present");
        check(a->appearance != NULL && a->appearance_size > 4u,
              "appearance decoded");
        check(a->appearance_bbox.x1 == 10.0 && a->appearance_bbox.y1 == 10.0,
              "appearance bbox");
    }
    qw_pdf_view_page_annotations_free(&annots);
    check(annots.items == NULL && annots.count == 0u, "annot free clears");
    qw_pdf_view_close(doc);
}


static void test_shading(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("shading-axial.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewShading shading;

    check(bytes != NULL, "shading fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "shading document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "shading page scope");
    memset(&shading, 0, sizeof(shading));
    check(qw_pdf_view_shading_in_scope(doc, scope, "Sh1", &shading) ==
              QW_STATUS_OK,
          "shading resolves");
    check(shading.type == 2, "axial type");
    check(shading.coords[2] == 100.0, "axial coords");
    check(shading.extend[0] == 1 && shading.extend[1] == 1, "extend flags");
    check(shading.has_ramp == 1, "exponential ramp");
    check(shading.c0[0] == 1.0 && shading.c0[2] == 0.0, "start colour");
    check(shading.c1[2] == 1.0 && shading.exponent == 1.0, "end/exponent");
    check(qw_pdf_view_shading_in_scope(doc, scope, "Nope", &shading) ==
              QW_STATUS_ERR_UNSUPPORTED,
          "unknown shading");
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_radial_shading(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("shading-radial.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewShading shading;

    check(bytes != NULL, "radial fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "radial document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "radial page scope");
    memset(&shading, 0, sizeof(shading));
    check(qw_pdf_view_shading_in_scope(doc, scope, "Sh2", &shading) ==
              QW_STATUS_OK,
          "radial resolves");
    check(shading.type == 3, "radial type");
    check(shading.coords[5] == 100.0 && shading.coords[2] == 0.0,
          "radial circles");
    check(shading.extend[0] == 1 && shading.extend[1] == 0,
          "radial extend");
    check(shading.has_ramp == 1 && shading.c0[0] == 1.0 &&
              shading.c0[1] == 1.0,
          "radial start colour");
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_pattern(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("tiling-pattern.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewPattern pattern;

    check(bytes != NULL, "pattern fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "pattern document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "pattern page scope");
    memset(&pattern, 0, sizeof(pattern));
    check(qw_pdf_view_pattern_in_scope(doc, scope, "P1", &pattern) ==
              QW_STATUS_OK,
          "pattern resolves");
    check(pattern.type == 1 && pattern.paint_type == 1, "tiling pattern");
    check(pattern.xstep == 10.0 && pattern.ystep == 10.0, "tile steps");
    check(pattern.bbox[2] == 10.0 && pattern.bbox[3] == 10.0, "tile bbox");
    check(pattern.content != NULL && pattern.content_size > 4u,
          "tile content decoded");
    check(qw_pdf_view_pattern_in_scope(doc, scope, "Nope", &pattern) ==
              QW_STATUS_ERR_UNSUPPORTED,
          "unknown pattern");
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_stitched_shading(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("shading-stitched.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewShading shading;

    check(bytes != NULL, "stitched fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "stitched document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "stitched page scope");
    memset(&shading, 0, sizeof(shading));
    check(qw_pdf_view_shading_in_scope(doc, scope, "Sh3", &shading) ==
              QW_STATUS_OK,
          "stitched resolves");
    check(shading.has_ramp == 1, "stitched ramp");
    check(shading.stop_count == 3, "three stops");
    if (shading.stop_count == 3) {
        check(shading.stop_t[0] == 0.0 && shading.stop_t[1] == 0.5 &&
                  shading.stop_t[2] == 1.0,
              "stop positions");
        check(shading.stop_rgb[0][0] == 1.0 &&
                  shading.stop_rgb[1][1] == 1.0 &&
                  shading.stop_rgb[2][2] == 1.0,
              "stop colours");
    }
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_sampled_shading(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("shading-sampled.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewShading shading;

    check(bytes != NULL, "sampled fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "sampled document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "sampled page scope");
    memset(&shading, 0, sizeof(shading));
    check(qw_pdf_view_shading_in_scope(doc, scope, "Sh4", &shading) ==
              QW_STATUS_OK,
          "sampled resolves");
    check(shading.has_ramp == 1, "sampled ramp");
    check(shading.stop_count == 4, "four samples");
    if (shading.stop_count == 4) {
        check(shading.stop_t[0] == 0.0 && shading.stop_t[3] == 1.0,
              "sample endpoints");
        check(shading.stop_rgb[0][0] == 1.0 && shading.stop_rgb[0][1] == 0.0,
              "first sample red");
        check(shading.stop_rgb[1][0] == 1.0 && shading.stop_rgb[1][1] == 1.0,
              "second sample yellow");
        check(shading.stop_rgb[3][2] == 1.0, "last sample blue");
    }
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_uncolored_pattern(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("tiling-uncolored.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewPattern pattern;

    check(bytes != NULL, "uncolored fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "uncolored document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "uncolored scope");
    memset(&pattern, 0, sizeof(pattern));
    check(qw_pdf_view_pattern_in_scope(doc, scope, "P2", &pattern) ==
              QW_STATUS_OK,
          "uncolored pattern resolves");
    check(pattern.paint_type == 2, "paint type 2");
    check(pattern.xstep == 10.0, "uncolored steps");
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_inline_images(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("inline-image.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageInlineImages inlines;

    check(bytes != NULL, "inline fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "inline document opens");
    free(bytes);
    if (doc == NULL) return;
    memset(&inlines, 0, sizeof(inlines));
    check(qw_pdf_view_page_inline_images(doc, 0u, &inlines) == QW_STATUS_OK,
          "inline images scan");
    check(inlines.count == 1u, "one inline image");
    if (inlines.count == 1u) {
        const QwPdfViewInlineImage *image = &inlines.items[0];
        check(image->offset < image->end_offset, "inline offsets");
        check(image->image.size == 6u, "inline payload size");
        check(image->image.width == 2u && image->image.height == 1u,
              "inline dimensions");
        check(image->image.media_type != NULL &&
                  strcmp(image->image.media_type, "application/octet-stream") == 0,
              "inline media type");
        check(image->image.data[0] == 255u && image->image.data[5] == 255u,
              "inline samples");
    }
    qw_pdf_view_page_inline_images_free(&inlines);
    check(inlines.items == NULL && inlines.count == 0u, "inline free clears");
    qw_pdf_view_close(doc);
}


static void test_mesh(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("mesh-gouraud.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewMesh mesh;

    check(bytes != NULL, "mesh fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "mesh document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "mesh page scope");
    memset(&mesh, 0, sizeof(mesh));
    check(qw_pdf_view_mesh_in_scope(doc, scope, "M1", &mesh) ==
              QW_STATUS_OK,
          "mesh resolves");
    check(mesh.type == 4, "mesh type");
    check(mesh.vertex_count == 3u, "three vertices");
    check(mesh.triangle_count == 1u, "one triangle");
    check(mesh.vertices != NULL && mesh.vertices[1].x == 10.0,
          "vertex position");
    check(mesh.vertices[0].rgb[0] == 1.0 && mesh.vertices[2].rgb[2] == 1.0,
          "vertex colours");
    qw_pdf_view_mesh_free(&mesh);
    check(mesh.vertices == NULL && mesh.triangle_count == 0u, "mesh free");
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_mesh_lattice(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("mesh-lattice.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewMesh mesh;

    check(bytes != NULL, "lattice fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "lattice document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "lattice page scope");
    memset(&mesh, 0, sizeof(mesh));
    check(qw_pdf_view_mesh_in_scope(doc, scope, "M2", &mesh) ==
              QW_STATUS_OK,
          "lattice resolves");
    check(mesh.type == 5, "lattice type");
    check(mesh.vertex_count == 4u, "four lattice vertices");
    check(mesh.triangle_count == 2u, "two lattice triangles");
    check(mesh.vertices[3].x == 10.0 && mesh.vertices[3].y == 10.0,
          "lattice vertex position");
    check(mesh.vertices[3].rgb[0] == 1.0, "lattice vertex colour");
    qw_pdf_view_mesh_free(&mesh);
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_outline_and_links(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("bookmarks.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewOutlineItem *items = NULL;
    size_t count = 0u;
    QwPdfViewPageLinks links;

    check(bytes != NULL, "bookmarks fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "bookmarks document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_outline(doc, &items, &count) == QW_STATUS_OK,
          "outline resolves");
    check(count == 2u, "two outline items");
    if (count == 2u) {
        check(items[0].title != NULL &&
                  strcmp(items[0].title, "Chapter One") == 0,
              "first title");
        check(items[0].has_destination == 1 && items[0].page_index == 1u,
              "first destination page");
        check(items[0].has_xy == 1 && items[0].y == 100.0,
              "first destination position");
        check(items[1].title != NULL &&
                  strcmp(items[1].title, "Chapter Two") == 0,
              "second title");
        check(items[1].has_destination == 1 && items[1].page_index == 0u,
              "named destination resolves");
    }
    qw_pdf_view_outline_free(items, count);

    memset(&links, 0, sizeof(links));
    check(qw_pdf_view_page_links(doc, 0u, &links) == QW_STATUS_OK,
          "page links");
    check(links.count == 2u, "two links");
    if (links.count == 2u) {
        check(links.items[0].kind == 1 && links.items[0].page_index == 1u,
              "goto link");
        check(links.items[0].has_xy == 1 && links.items[0].y == 100.0,
              "goto position");
        check(links.items[1].kind == 2 && links.items[1].uri != NULL &&
                  strcmp(links.items[1].uri, "https://example.com") == 0,
              "uri link");
    }
    qw_pdf_view_page_links_free(&links);
    check(links.items == NULL && links.count == 0u, "links free clears");
    qw_pdf_view_close(doc);
}


static void test_labels_and_preferences(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("labels-prefs.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageLabel *labels = NULL;
    size_t count = 0u;
    QwPdfViewPreferences prefs;

    check(bytes != NULL, "labels fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "labels document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_page_labels(doc, &labels, &count) == QW_STATUS_OK,
          "page labels resolve");
    check(count == 2u, "two label ranges");
    if (count == 2u) {
        check(labels[0].start_page == 0u && labels[0].style == 0,
              "first range");
        check(labels[0].prefix != NULL &&
                  strcmp(labels[0].prefix, "Cover ") == 0,
              "first prefix");
        check(labels[0].start_number == 1, "first start number");
        check(labels[1].start_page == 2u && labels[1].style == 2,
              "second range lower roman");
    }
    qw_pdf_view_page_labels_free(labels, count);

    memset(&prefs, 0, sizeof(prefs));
    check(qw_pdf_view_preferences(doc, &prefs) == QW_STATUS_OK,
          "preferences resolve");
    check(prefs.hide_toolbar == 1, "hide toolbar");
    check(prefs.display_doc_title == 1, "display doc title");
    check(prefs.direction == 1, "r2l direction");
    check(prefs.print_scaling_none == 1, "print scaling none");
    qw_pdf_view_close(doc);
}


static void test_mesh_coons(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("mesh-coons.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewMesh mesh;

    check(bytes != NULL, "coons fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "coons document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "coons page scope");
    memset(&mesh, 0, sizeof(mesh));
    check(qw_pdf_view_mesh_in_scope(doc, scope, "M3", &mesh) ==
              QW_STATUS_OK,
          "coons resolves");
    check(mesh.type == 6, "coons type");
    check(mesh.vertex_count == 49u, "coons tessellation vertices");
    check(mesh.triangle_count == 72u, "coons tessellation triangles");
    if (mesh.triangle_count == 72u) {
        check(mesh.vertices[0].x == 0.0 && mesh.vertices[0].y == 0.0,
              "coons origin");
        check(mesh.vertices[48].x == 30.0 && mesh.vertices[48].y == 30.0,
              "coons far corner");
        check(mesh.vertices[0].rgb[0] == 1.0 && mesh.vertices[0].rgb[1] == 0.0,
              "coons TL red");
        check(mesh.vertices[48].rgb[2] == 1.0, "coons BR blue");
    }
    qw_pdf_view_mesh_free(&mesh);
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_mesh_tensor(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("mesh-tensor.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    QwPdfViewScope *scope = NULL;
    QwPdfViewMesh mesh;

    check(bytes != NULL, "tensor fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "tensor document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
          "tensor page scope");
    memset(&mesh, 0, sizeof(mesh));
    check(qw_pdf_view_mesh_in_scope(doc, scope, "M4", &mesh) == QW_STATUS_OK,
          "tensor resolves");
    check(mesh.type == 7, "tensor type");
    check(mesh.vertex_count == 49u, "tensor vertices");
    check(mesh.triangle_count == 72u, "tensor triangles");
    if (mesh.vertex_count == 49u) {
        check(mesh.vertices[0].x == 0.0 && mesh.vertices[0].y == 0.0,
              "tensor origin");
        check(mesh.vertices[48].x == 30.0 && mesh.vertices[48].y == 30.0,
              "tensor far corner");
        check(mesh.vertices[0].rgb[0] == 1.0, "tensor TL red");
        check(mesh.vertices[48].rgb[2] == 1.0, "tensor BR blue");
    }
    qw_pdf_view_mesh_free(&mesh);
    qw_pdf_view_scope_free(scope);
    qw_pdf_view_close(doc);
}


static void test_font_differences(void) {
    size_t size = 0;
    unsigned char *bytes = read_fixture("font-differences.pdf", &size);
    QwPdfViewDoc *doc = NULL;
    uint32_t codepoint = 0u;

    check(bytes != NULL, "differences fixture present");
    if (bytes == NULL) return;
    check(qw_pdf_view_open_memory(bytes, size, NULL, &doc, NULL) ==
              QW_STATUS_OK,
          "differences document opens");
    free(bytes);
    if (doc == NULL) return;
    check(qw_pdf_view_font_unicode(doc, 0u, "F1", 65u, &codepoint) ==
              QW_STATUS_OK,
          "differences code resolves");
    check(codepoint == 0xE9u, "Differences maps A to eacute");
    codepoint = 0u;
    check(qw_pdf_view_font_unicode(doc, 0u, "F1", 66u, &codepoint) ==
              QW_STATUS_OK,
          "uniXXXX code resolves");
    check(codepoint == 0x4E2Du, "uni4E2D maps to the CJK scalar");
    codepoint = 0u;
    check(qw_pdf_view_font_unicode(doc, 0u, "F1", 128u, &codepoint) ==
              QW_STATUS_OK,
          "WinAnsi base code resolves");
    check(codepoint == 0x20ACu, "WinAnsi 128 is the euro sign");
    {
        QwPdfViewScope *scope = NULL;
        QwPdfViewFontProgram program;
        QwPdfViewGlyph *glyphs = NULL;
        size_t glyph_count = 0u;
        check(qw_pdf_view_scope_page(doc, 0u, &scope) == QW_STATUS_OK,
              "scope opens for the text run");
        memset(&program, 0, sizeof(program));
        check(qw_pdf_view_text_run_in_scope(doc, scope, "F1",
                                            (const uint8_t *)"AB", 2u,
                                            &program, &glyphs,
                                            &glyph_count) == QW_STATUS_OK,
              "text run resolves");
        check(glyph_count == 2u, "two glyphs in the run");
        check(program.size > 0u, "run carries the font program");
        if (glyph_count == 2u) {
            check(glyphs[0].gid != 0u, "first glyph has an id");
            check(glyphs[0].advance > 0u, "first glyph has an advance");
        }
        free(glyphs);
        qw_pdf_view_scope_free(scope);
    }
    {
        char name[64];
        memset(name, 0, sizeof(name));
        check(qw_pdf_view_font_glyph_name(doc, 0u, "F1", 65u, name,
                                          sizeof(name)) == QW_STATUS_OK,
              "glyph name is available");
        check(strcmp(name, "eacute") == 0, "Differences name is eacute");
        memset(name, 0, sizeof(name));
        check(qw_pdf_view_font_glyph_name(doc, 0u, "F1", 128u, name,
                                          sizeof(name)) == QW_STATUS_OK &&
                  name[0] != '\0',
              "base-encoding glyph name is available");
    }
    qw_pdf_view_close(doc);
}


static void test_text_line_ids(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageText text;
    size_t text_runs = 0u;
    size_t quad_runs = 0u;
    size_t i;

    snprintf(path, sizeof(path), "%s/text-lines.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "text-lines fixture opens");
    if (doc == NULL) return;
    memset(&text, 0, sizeof(text));
    check(qw_pdf_view_page_text(doc, 0u, &text) == QW_STATUS_OK,
          "text-lines page text");
    check(text.run_count >= 4u, "per-character runs are emitted");
    for (i = 0u; i < text.run_count; ++i) {
        if (text.runs[i].text != NULL) {
            ++text_runs;
        } else {
            ++quad_runs;
            check(text.runs[i].bbox.x0 < text.runs[i].bbox.x1 &&
                      text.runs[i].bbox.y0 < text.runs[i].bbox.y1,
                  "character quad is non-degenerate");
        }
    }
    check(text_runs == 2u, "two combined text runs");
    check(quad_runs >= 4u, "each character has a quad run");
    {
        size_t first_line = (size_t)-1;
        size_t second_line = (size_t)-1;
        for (i = 0u; i < text.run_count; ++i) {
            if (text.runs[i].text != NULL) {
                if (first_line == (size_t)-1) {
                    first_line = text.runs[i].line_id;
                    check(strcmp(text.runs[i].text, "AB") == 0,
                          "first line text");
                } else if (second_line == (size_t)-1) {
                    second_line = text.runs[i].line_id;
                    check(strcmp(text.runs[i].text, "CD") == 0,
                          "second line text");
                }
            }
        }
        check(first_line != second_line, "lines get distinct ids");
    }
    qw_pdf_view_page_text_free(&text);
    qw_pdf_view_close(doc);
}


static void test_char_quads(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewCharQuad *quads = NULL;
    size_t count = 0u;

    snprintf(path, sizeof(path), "%s/text-lines.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "char quad fixture opens");
    if (doc == NULL) return;
    check(qw_pdf_view_page_char_quads(doc, 0u, &quads, &count) == QW_STATUS_OK,
          "char quads collected");
    check(count == 4u, "one quad per character");
    if (count == 4u) {
        check(quads[0].bbox.x0 < quads[1].bbox.x0, "first pair is left to right");
        check(quads[0].code == 'A' && quads[1].code == 'B' &&
                  quads[2].code == 'C' && quads[3].code == 'D',
              "quads carry source character codes");
        check(quads[2].bbox.x0 < quads[3].bbox.x0,
              "second pair is left to right");
        check(quads[0].line_id != quads[2].line_id,
              "separate lines for the two pairs");
        check(quads[0].bbox.y0 > quads[2].bbox.y0, "first line is above");
        check(quads[0].bbox.x0 < quads[0].bbox.x1 &&
                  quads[0].bbox.y0 < quads[0].bbox.y1,
              "quad is non-degenerate");
    }
    free(quads);
    qw_pdf_view_close(doc);
}


static void test_rotated_char_quads(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewCharQuad *quads = NULL;
    size_t count = 0u;

    snprintf(path, sizeof(path), "%s/text-rotated.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "rotated text fixture opens");
    if (doc == NULL) return;
    check(qw_pdf_view_page_char_quads(doc, 0u, &quads, &count) == QW_STATUS_OK,
          "rotated quads collected");
    check(count == 2u, "two rotated characters");
    if (count == 2u) {
        check(quads[0].code == 'A' && quads[1].code == 'B',
              "rotated codes preserved");
        check(quads[0].corners[1].y - quads[0].corners[0].y > 3.0,
              "rotated baseline advances upward");
        check(quads[0].corners[1].x - quads[0].corners[0].x < 1.0,
              "rotated baseline has no horizontal advance");
    }
    free(quads);
    qw_pdf_view_close(doc);
}




static void test_rotated_line_ids(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageText text;
    const QwPdfViewRun *first = NULL;
    const QwPdfViewRun *second = NULL;
    size_t i;
    snprintf(path, sizeof(path), "%s/text-rotated-lines.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "rotated lines fixture opens");
    if (doc == NULL) return;
    memset(&text, 0, sizeof(text));
    check(qw_pdf_view_page_text(doc, 0u, &text) == QW_STATUS_OK,
          "rotated lines page text");
    for (i = 0u; i < text.run_count; ++i) {
        if (text.runs[i].text == NULL) continue;
        if (first == NULL) first = &text.runs[i];
        else second = &text.runs[i];
    }
    check(first != NULL && second != NULL, "two rotated text runs");
    if (first != NULL && second != NULL) {
        check(strcmp(first->text, "AB") == 0 &&
                  strcmp(second->text, "CD") == 0,
              "rotated line texts");
        check(first->line_id != second->line_id,
              "parallel rotated lines get distinct ids");
    }
    qw_pdf_view_page_text_free(&text);
    qw_pdf_view_close(doc);
}


static void test_rotated_run_order(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageText text;
    const QwPdfViewRun *first = NULL;
    const QwPdfViewRun *second = NULL;
    size_t i;
    snprintf(path, sizeof(path), "%s/text-rotated-order.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "rotated order fixture opens");
    if (doc == NULL) return;
    memset(&text, 0, sizeof(text));
    check(qw_pdf_view_page_text(doc, 0u, &text) == QW_STATUS_OK,
          "rotated order page text");
    for (i = 0u; i < text.run_count; ++i) {
        if (text.runs[i].text == NULL) continue;
        if (first == NULL) first = &text.runs[i];
        else if (second == NULL) second = &text.runs[i];
    }
    check(first != NULL && second != NULL, "two text runs on the line");
    if (first != NULL && second != NULL) {
        check(first->line_id == second->line_id, "same rotated line");
        check(strcmp(first->text, "AB") == 0 &&
                  strcmp(second->text, "CD") == 0,
              "runs ordered along the baseline");
        check(first->origin_y < second->origin_y,
              "earlier baseline position comes first");
    }
    qw_pdf_view_page_text_free(&text);
    qw_pdf_view_close(doc);
}


static void test_reference_count(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewDoc *kept;
    QwPdfViewPageInfo info;
    snprintf(path, sizeof(path), "%s/cropbox.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "refcount fixture opens");
    if (doc == NULL) return;
    kept = qw_pdf_view_retain(doc);
    check(kept == doc, "retain returns the same handle");
    qw_pdf_view_release(doc);
    check(qw_pdf_view_page_count(kept) == 1u,
          "retained handle stays usable after one release");
    memset(&info, 0, sizeof(info));
    check(qw_pdf_view_page_info(kept, 0u, &info) == QW_STATUS_OK,
          "retained handle serves page info");
    kept = qw_pdf_view_retain(kept);
    qw_pdf_view_release(kept);
    qw_pdf_view_release(kept);
    qw_pdf_view_release(NULL);
}


typedef struct QwProbeJob {
    QwPdfViewDoc *doc;
    int iterations;
    int ok;
} QwProbeJob;

static void probe_run(QwProbeJob *job) {
    int iteration;
    job->ok = 1;
    for (iteration = 0; iteration < job->iterations; ++iteration) {
        QwPdfViewDoc *held = qw_pdf_view_retain(job->doc);
        size_t pages = qw_pdf_view_page_count(held);
        size_t page;
        if (held != job->doc) {
            job->ok = 0;
        }
        for (page = 0u; page < pages; ++page) {
            QwPdfViewPageInfo info;
            memset(&info, 0, sizeof(info));
            info.struct_size = sizeof(info);
            if (qw_pdf_view_page_info(held, page, &info) != QW_STATUS_OK) {
                job->ok = 0;
            }
        }
        qw_pdf_view_release(held);
    }
}

#if defined(_WIN32)
static DWORD WINAPI probe_thread(LPVOID argument) {
    probe_run((QwProbeJob *)argument);
    return 0;
}
#else
static void *probe_thread(void *argument) {
    probe_run((QwProbeJob *)argument);
    return NULL;
}
#endif

static void test_reference_count_threads(void) {
    enum { THREADS = 4, ITERATIONS = 40 };
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwProbeJob jobs[THREADS];
    int index;
    snprintf(path, sizeof(path), "%s/cropbox.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "thread refcount fixture opens");
    if (doc == NULL) return;
    for (index = 0; index < THREADS; ++index) {
        jobs[index].doc = doc;
        jobs[index].iterations = ITERATIONS;
        jobs[index].ok = 0;
    }
#if defined(_WIN32)
    {
        HANDLE threads[THREADS];
        for (index = 0; index < THREADS; ++index) {
            threads[index] = CreateThread(NULL, 0, probe_thread,
                                          &jobs[index], 0, NULL);
            check(threads[index] != NULL, "probe thread starts");
        }
        for (index = 0; index < THREADS; ++index) {
            if (threads[index] != NULL) {
                (void)WaitForSingleObject(threads[index], INFINITE);
                CloseHandle(threads[index]);
            }
        }
    }
#else
    {
        pthread_t threads[THREADS];
        for (index = 0; index < THREADS; ++index) {
            check(pthread_create(&threads[index], NULL, probe_thread,
                                 &jobs[index]) == 0,
                  "probe thread starts");
        }
        for (index = 0; index < THREADS; ++index) {
            (void)pthread_join(threads[index], NULL);
        }
    }
#endif
    for (index = 0; index < THREADS; ++index) {
        check(jobs[index].ok, "concurrent retain/query/release succeeds");
    }
    check(qw_pdf_view_page_count(doc) == 1u,
          "handle survives concurrent retain/release");
    qw_pdf_view_release(doc);
}

static void test_char_quads_after_text(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageText first;
    QwPdfViewPageText second;
    QwPdfViewCharQuad *quads = NULL;
    size_t count = 0u;

    snprintf(path, sizeof(path), "%s/text-lines.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "quads-after-text fixture opens");
    if (doc == NULL) return;
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    check(qw_pdf_view_page_text(doc, 0u, &first) == QW_STATUS_OK,
          "first page text snapshot");
    check(qw_pdf_view_page_text(doc, 0u, &second) == QW_STATUS_OK,
          "second page text snapshot (font cache must not dangle)");
    check(second.run_count == first.run_count,
          "second snapshot keeps the run count");
    qw_pdf_view_page_text_free(&second);
    check(qw_pdf_view_page_char_quads(doc, 0u, &quads, &count) ==
              QW_STATUS_OK,
          "quads after text are collected");
    check(count == 4u, "quads after text keep four characters");
    free(quads);
    qw_pdf_view_page_text_free(&first);
    qw_pdf_view_close(doc);
}


static void test_image_size_mismatch(void) {
    char path[1024];
    QwPdfViewDoc *doc = NULL;
    QwPdfViewPageImages images;

    snprintf(path, sizeof(path), "%s/image-icc-size-mismatch.pdf", data_dir());
    check(qw_pdf_view_open_file(path, NULL, &doc, NULL) == QW_STATUS_OK,
          "size-mismatch fixture opens");
    if (doc == NULL) return;
    memset(&images, 0, sizeof(images));
    images.struct_size = sizeof(images);
    check(qw_pdf_view_page_images(doc, 0u, &images) == QW_STATUS_OK,
          "size-mismatch page images returns");
    check(images.count == 0u,
          "image whose samples overflow the payload is skipped");
    if (images.count > 0u) {
        qw_pdf_view_page_images_free(&images);
    }
    qw_pdf_view_close(doc);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    test_geometry();
    test_rotation();
    test_encryption();
    test_text_layer();
    test_text_line_ids();
    test_char_quads();
    test_char_quads_after_text();
    test_image_size_mismatch();
    test_reference_count();
    test_reference_count_threads();
    test_rotated_char_quads();
    test_rotated_line_ids();
    test_rotated_run_order();
    test_image_blobs();
    test_fonts();
    test_font_differences();
    test_page_content();
    test_text_width();
    test_form_xobjects();
    test_scoped_resources();
    test_annotations();
    test_shading();
    test_radial_shading();
    test_pattern();
    test_stitched_shading();
    test_sampled_shading();
    test_uncolored_pattern();
    test_inline_images();
    test_mesh();
    test_mesh_lattice();
    test_mesh_coons();
    test_mesh_tensor();
    test_outline_and_links();
    test_labels_and_preferences();
    test_budget();
    test_action_mapping();
    test_file_and_errors();
    if (failures != 0) {
        fprintf(stderr, "pdf_view_test: %d failure(s)\n", failures);
        return 1;
    }
    puts("pdf_view_test: all checks passed");
    return 0;
}
