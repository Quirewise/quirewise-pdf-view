/*
 * PDF view handles: lifetime, page geometry and the encryption state machine.
 *
 * The parser lives in quirewise-pdf; this translation unit only owns the
 * handle, the arena that backs one parse, and the reopen path used by unlock.
 */

#include "quirewise/pdf_view/pdf_view.h"

#include "quirewise/pdf/internal/pdf_internal.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define QW_PDF_VIEW_ARENA_BLOCK (64u * 1024u)

struct QwPdfViewDoc {
    QwArena *arena;
    uint8_t *bytes;
    size_t size;
    QwPdfDocument *document;
    QwPdfViewLockState lock;
    QwError error;
    QwLimits limits;
    int repair_level;
};

static QwStatus qw_pdf_view_parse(QwPdfViewDoc *doc, const char *password) {
    QwSource source;
    QwPdfDocument *document = NULL;
    QwStatus status;

    if (qw_source_memory(doc->bytes, doc->size, &source) != QW_STATUS_OK) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    status = qw_pdf_open_ex(&source, &doc->limits, doc->repair_level,
                           password, 1, doc->arena, &document, NULL);
    if (status != QW_STATUS_OK) {
        return status;
    }
    doc->document = document;
    if (qw_pdf_is_encrypted(document) && !qw_pdf_crypt_ready(document)) {
        doc->lock = password != NULL && password[0] != '\0'
                        ? QW_PDF_VIEW_WRONG_PASSWORD
                        : QW_PDF_VIEW_LOCKED;
        return QW_STATUS_OK;
    }
    doc->lock = QW_PDF_VIEW_UNLOCKED;
    return QW_STATUS_OK;
}

static void qw_pdf_view_destroy(QwPdfViewDoc *doc) {
    if (doc == NULL) {
        return;
    }
    if (doc->arena != NULL) {
        qw_arena_destroy(doc->arena);
    }
    free(doc);
}

static void qw_pdf_view_record_error(QwPdfViewDoc *doc, QwStatus status,
                                     const char *code, const char *message,
                                     QwError *error) {
    qw_error_set(&doc->error, status, code, message);
    if (error != NULL) {
        *error = doc->error;
    }
}

static QwStatus qw_pdf_view_open_owned(uint8_t *bytes, size_t size,
                                       const QwPdfViewOptions *options,
                                       QwPdfViewDoc **out_doc, QwError *error) {
    QwPdfViewDoc *doc;
    QwStatus status;

    if (bytes == NULL || size == 0u || out_doc == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_doc = NULL;
    doc = (QwPdfViewDoc *)calloc(1u, sizeof(*doc));
    if (doc == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    qw_error_clear(&doc->error);
    qw_limits_init(&doc->limits);
    if (options != NULL) {
        doc->limits = options->limits;
        doc->repair_level = options->repair_level;
    }
    qw_limits_apply_defaults(&doc->limits);
    doc->arena = qw_arena_create(QW_PDF_VIEW_ARENA_BLOCK);
    if (doc->arena == NULL) {
        free(doc);
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    doc->bytes = (uint8_t *)qw_arena_alloc(doc->arena, size, 1);
    if (doc->bytes == NULL) {
        qw_pdf_view_destroy(doc);
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    memcpy(doc->bytes, bytes, size);
    doc->size = size;

    status = qw_pdf_view_parse(doc, options != NULL ? options->password : NULL);
    if (status != QW_STATUS_OK) {
        qw_error_set(error, status, "pdf/open_failed", "cannot open the PDF");
        qw_pdf_view_destroy(doc);
        return status;
    }
    *out_doc = doc;
    return QW_STATUS_OK;
}

void qw_pdf_view_options_init(QwPdfViewOptions *options) {
    if (options == NULL) {
        return;
    }
    memset(options, 0, sizeof(*options));
    options->struct_size = sizeof(*options);
    qw_limits_init(&options->limits);
}

QwStatus qw_pdf_view_open_memory(const void *data, size_t size,
                                 const QwPdfViewOptions *options,
                                 QwPdfViewDoc **out_doc, QwError *error) {
    return qw_pdf_view_open_owned((uint8_t *)data, size, options, out_doc,
                                  error);
}

QwStatus qw_pdf_view_open_file(const char *utf8_path,
                               const QwPdfViewOptions *options,
                               QwPdfViewDoc **out_doc, QwError *error) {
    QwSource source;
    QwBuffer buffer;
    QwError read_error;
    QwStatus status;

    if (utf8_path == NULL || out_doc == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_doc = NULL;
    qw_error_clear(&read_error);
    status = qw_source_file(utf8_path, &source, &read_error);
    if (status != QW_STATUS_OK) {
        if (error != NULL) {
            *error = read_error;
        }
        return status;
    }
    qw_buffer_init(&buffer);
    {
        QwLimits limits;
        qw_limits_init(&limits);
        qw_limits_apply_defaults(&limits);
        if (options != NULL) {
            limits = options->limits;
            qw_limits_apply_defaults(&limits);
        }
        status = qw_source_read_all(&source, &buffer, &limits, &read_error);
    }
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        if (error != NULL) {
            *error = read_error;
        }
        return status;
    }
    status = qw_pdf_view_open_owned(buffer.data, buffer.size, options, out_doc,
                                    error);
    qw_buffer_free(&buffer);
    return status;
}

void qw_pdf_view_close(QwPdfViewDoc *doc) {
    qw_pdf_view_destroy(doc);
}

const QwError *qw_pdf_view_last_error(const QwPdfViewDoc *doc) {
    if (doc == NULL) {
        return NULL;
    }
    return &doc->error;
}

size_t qw_pdf_view_page_count(const QwPdfViewDoc *doc) {
    if (doc == NULL || doc->document == NULL) {
        return 0u;
    }
    return qw_pdf_page_count(doc->document);
}

QwPdfViewLockState qw_pdf_view_lock_state(const QwPdfViewDoc *doc) {
    if (doc == NULL) {
        return QW_PDF_VIEW_LOCKED;
    }
    return doc->lock;
}

QwStatus qw_pdf_view_unlock(QwPdfViewDoc *doc, const char *password,
                            QwError *error) {
    QwArena *arena;
    uint8_t *bytes;
    QwPdfViewDoc attempt;
    QwStatus status;

    if (doc == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock == QW_PDF_VIEW_UNLOCKED) {
        qw_error_clear(&doc->error);
        if (error != NULL) {
            *error = doc->error;
        }
        return QW_STATUS_OK;
    }
    arena = qw_arena_create(QW_PDF_VIEW_ARENA_BLOCK);
    if (arena == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    bytes = (uint8_t *)qw_arena_alloc(arena, doc->size, 1);
    if (bytes == NULL) {
        qw_arena_destroy(arena);
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    memcpy(bytes, doc->bytes, doc->size);

    memset(&attempt, 0, sizeof(attempt));
    attempt.arena = arena;
    attempt.bytes = bytes;
    attempt.size = doc->size;
    attempt.limits = doc->limits;
    attempt.repair_level = doc->repair_level;
    status = qw_pdf_view_parse(&attempt, password);
    if (status == QW_STATUS_OK && attempt.lock == QW_PDF_VIEW_UNLOCKED) {
        qw_arena_destroy(doc->arena);
        doc->arena = arena;
        doc->bytes = bytes;
        doc->document = attempt.document;
        doc->lock = QW_PDF_VIEW_UNLOCKED;
        qw_error_clear(&doc->error);
        if (error != NULL) {
            *error = doc->error;
        }
        return QW_STATUS_OK;
    }
    qw_arena_destroy(arena);
    if (status != QW_STATUS_OK) {
        qw_pdf_view_record_error(doc, status, "pdf/unlock_failed",
                                 "cannot reopen the document", error);
        return status;
    }
    doc->lock = QW_PDF_VIEW_WRONG_PASSWORD;
    qw_pdf_view_record_error(doc, QW_STATUS_ERR_SECURITY,
                             "pdf/wrong_password",
                             "the password does not unlock this document",
                             error);
    return QW_STATUS_ERR_SECURITY;
}

static int qw_pdf_view_normalize_rotation(int rotation) {
    int normalized = rotation % 360;
    if (normalized < 0) {
        normalized += 360;
    }
    if (normalized % 90 != 0) {
        normalized = ((normalized + 45) / 90) * 90;
        normalized %= 360;
    }
    return normalized;
}

QwStatus qw_pdf_view_page_info(const QwPdfViewDoc *doc, size_t index,
                               QwPdfViewPageInfo *out_info) {
    const QwPdfPage *page;
    double user_unit = 1.0;
    double width;
    double height;
    QwPdfObj *user_unit_obj;

    if (doc == NULL || out_info == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = sizeof(*out_info);
    out_info->index = index;
    out_info->media_box.x0 = page->media_x0;
    out_info->media_box.y0 = page->media_y0;
    out_info->media_box.x1 = page->media_x1;
    out_info->media_box.y1 = page->media_y1;
    if (page->has_crop) {
        out_info->has_crop_box = 1;
        out_info->crop_box.x0 = page->crop_x0;
        out_info->crop_box.y0 = page->crop_y0;
        out_info->crop_box.x1 = page->crop_x1;
        out_info->crop_box.y1 = page->crop_y1;
    } else {
        out_info->crop_box = out_info->media_box;
    }
    out_info->rotation = qw_pdf_view_normalize_rotation(page->rotate);

    user_unit_obj = qw_pdf_dict_get(doc->document, page->dict, "UserUnit");
    if (user_unit_obj != NULL) {
        user_unit = qw_pdf_obj_number(doc->document, user_unit_obj, 1.0);
        if (!(user_unit > 0.0)) {
            user_unit = 1.0;
        }
    }
    out_info->user_unit = user_unit;
    width = fabs(out_info->crop_box.x1 - out_info->crop_box.x0) * user_unit;
    height = fabs(out_info->crop_box.y1 - out_info->crop_box.y0) * user_unit;
    if (out_info->rotation == 90 || out_info->rotation == 270) {
        out_info->width = height;
        out_info->height = width;
    } else {
        out_info->width = width;
        out_info->height = height;
    }
    return QW_STATUS_OK;
}

uint32_t qw_pdf_view_abi_version(void) {
    return QUIREWISE_PDF_VIEW_ABI_VERSION;
}
