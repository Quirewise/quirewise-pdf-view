/*
 * PDF view handles: lifetime, page geometry and the encryption state machine.
 *
 * The parser lives in quirewise-pdf; this translation unit only owns the
 * handle, the arena that backs one parse, and the reopen path used by unlock.
 */

#include "quirewise/pdf_view/pdf_view.h"

#include "quirewise/pdf/internal/pdf_internal.h"

#include <math.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <stdio.h>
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
    atomic_int refcount;
    atomic_size_t allocated; /* bytes outstanding in caller-owned snapshots */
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

static void qw_pdf_view_destroy(QwPdfViewDoc *doc);

QwPdfViewDoc *qw_pdf_view_retain(QwPdfViewDoc *doc) {
    if (doc != NULL) {
        (void)atomic_fetch_add_explicit(&doc->refcount, 1,
                                        memory_order_relaxed);
    }
    return doc;
}

void qw_pdf_view_release(QwPdfViewDoc *doc) {
    int previous;
    if (doc == NULL) {
        return;
    }
    previous = atomic_fetch_sub_explicit(&doc->refcount, 1,
                                         memory_order_acq_rel);
    if (previous == 1) {
        qw_pdf_view_destroy(doc);
    }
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

static int qw_pdf_view_budget_ok(const QwPdfViewDoc *doc, size_t extra) {
    uint64_t limit = doc->limits.max_memory;
    if (limit == 0u) {
        return 1;
    }
    return (uint64_t)atomic_load_explicit(&doc->allocated,
                                          memory_order_relaxed) +
               (uint64_t)extra <=
           limit;
}

static void qw_pdf_view_budget_charge(QwPdfViewDoc *doc, size_t bytes) {
    (void)atomic_fetch_add_explicit(&doc->allocated, bytes,
                                    memory_order_relaxed);
}

static void qw_pdf_view_budget_release(QwPdfViewDoc *doc, size_t bytes) {
    if (doc == NULL) {
        return;
    }
    (void)atomic_fetch_sub_explicit(&doc->allocated, bytes,
                                    memory_order_relaxed);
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
    if (options != NULL && options->limits.max_bytes != 0u &&
        (uint64_t)size > options->limits.max_bytes) {
        return QW_STATUS_ERR_RESOURCE_LIMIT;
    }
    *out_doc = NULL;
    doc = (QwPdfViewDoc *)calloc(1u, sizeof(*doc));
    if (doc == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    qw_error_clear(&doc->error);
    atomic_init(&doc->refcount, 1);
    atomic_init(&doc->allocated, 0u);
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
    qw_pdf_view_release(doc);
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

static char *qw_pdf_view_strdup(const char *text) {
    size_t length;
    char *copy;

    if (text == NULL) {
        return NULL;
    }
    length = strlen(text);
    copy = (char *)malloc(length + 1u);
    if (copy != NULL) {
        memcpy(copy, text, length + 1u);
    }
    return copy;
}

static void qw_pdf_view_free_runs(QwPdfViewRun *runs, size_t count) {
    size_t i;

    if (runs == NULL) {
        return;
    }
    for (i = 0u; i < count; ++i) {
        free((void *)runs[i].text);
        free((void *)runs[i].font_name);
        free((void *)runs[i].image_media_type);
        free((void *)runs[i].image_data);
    }
    free(runs);
}

QwStatus qw_pdf_view_page_text(QwPdfViewDoc *doc, size_t index,
                               QwPdfViewPageText *out_text) {
    const QwPdfPage *page;
    QwPdfPageText page_text;
    QwArena *arena;
    QwStatus status;

    if (doc == NULL || out_text == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_text, 0, sizeof(*out_text));
    out_text->struct_size = sizeof(*out_text);
    arena = qw_arena_create(QW_PDF_VIEW_ARENA_BLOCK);
    if (arena == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    memset(&page_text, 0, sizeof(page_text));
    status = qw_pdf_extract_text(doc->document, page, arena, &page_text, NULL);
    if (status == QW_STATUS_OK && page_text.run_count > 0u) {
        size_t estimate = page_text.run_count * sizeof(QwPdfViewRun);
        size_t estimate_index;
        QwPdfViewRun *runs;

        for (estimate_index = 0u; estimate_index < page_text.run_count;
             ++estimate_index) {
            const QwPdfTextRun *source = &page_text.runs[estimate_index];
            if (source->text != NULL) estimate += strlen(source->text) + 1u;
            if (source->font_name != NULL) estimate += strlen(source->font_name) + 1u;
            if (source->image_media_type != NULL)
                estimate += strlen(source->image_media_type) + 1u;
            if (source->is_image && source->image_data != NULL)
                estimate += source->image_size;
        }
        if (!qw_pdf_view_budget_ok(doc, estimate)) {
            qw_pdf_clear_font_cache(doc->document);
        qw_arena_destroy(arena);
            return QW_STATUS_ERR_RESOURCE_LIMIT;
        }
        runs =
            (QwPdfViewRun *)calloc(page_text.run_count, sizeof(QwPdfViewRun));
        size_t i;
        double line_y0 = 0.0;
        double line_y1 = 0.0;
        double line_proj = 0.0;
        double text_key = 0.0;
        size_t line_id = 0u;
        size_t text_line_id = 0u;
        int have_line = 0;
        int have_text_line = 0;

        if (runs == NULL) {
            qw_pdf_clear_font_cache(doc->document);
        qw_arena_destroy(arena);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        for (i = 0u; i < page_text.run_count; ++i) {
            const QwPdfTextRun *source = &page_text.runs[i];
            QwPdfViewRun *run = &runs[i];

            run->bbox.x0 = source->bbox.x0;
            run->bbox.y0 = source->bbox.y0;
            run->bbox.x1 = source->bbox.x1;
            run->bbox.y1 = source->bbox.y1;
            run->font_size = source->font_size;
            run->color = source->color;
            run->origin_x = source->origin_x;
            run->origin_y = source->origin_y;
            run->tm_a = source->tm_a;
            run->tm_b = source->tm_b;
            run->tm_c = source->tm_c;
            run->tm_d = source->tm_d;
            run->is_image = source->is_image;
            run->image_width = source->image_width;
            run->image_height = source->image_height;
            if (source->is_image && source->image_data != NULL &&
                source->image_size > 0u) {
                uint8_t *copy = (uint8_t *)malloc(source->image_size);
                if (copy == NULL) {
                    qw_pdf_view_free_runs(runs, page_text.run_count);
                    qw_pdf_clear_font_cache(doc->document);
        qw_arena_destroy(arena);
                    return QW_STATUS_ERR_OUT_OF_MEMORY;
                }
                memcpy(copy, source->image_data, source->image_size);
                run->image_data = copy;
                run->image_size = source->image_size;
            }
            run->text = qw_pdf_view_strdup(source->text);
            run->font_name = qw_pdf_view_strdup(source->font_name);
            run->image_media_type =
                qw_pdf_view_strdup(source->image_media_type);
            if ((source->text != NULL && run->text == NULL) ||
                (source->font_name != NULL && run->font_name == NULL) ||
                (source->image_media_type != NULL &&
                 run->image_media_type == NULL)) {
                qw_pdf_view_free_runs(runs, page_text.run_count);
                qw_pdf_clear_font_cache(doc->document);
        qw_arena_destroy(arena);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }

            if (run->text != NULL && !run->is_image) {
                double width = run->bbox.x1 - run->bbox.x0;
                double height = run->bbox.y1 - run->bbox.y0;
                int vertical;
                if (fabs(run->tm_a) + fabs(run->tm_b) > 0.0) {
                    vertical = fabs(run->tm_b) > fabs(run->tm_a);
                } else {
                    vertical = height > width;
                }
                double key = vertical ? (run->bbox.x0 + run->bbox.x1) * 0.5
                                      : (run->bbox.y0 + run->bbox.y1) * 0.5;
                double tolerance = vertical ? width * 0.5 : height * 0.5;
                if (tolerance < 2.0) {
                    tolerance = 2.0;
                }
                if (!have_text_line || fabs(key - text_key) > tolerance) {
                    if (have_text_line) {
                        ++text_line_id;
                    }
                    text_key = key;
                    have_text_line = 1;
                }
                run->line_id = text_line_id;
                line_id = text_line_id;
                have_line = 1;
                line_y0 = run->bbox.y0;
                line_y1 = run->bbox.y1;
                continue;
            }
            if (!have_line) {
                have_line = 1;
                line_id = 0u;
                line_y0 = run->bbox.y0;
                line_y1 = run->bbox.y1;
            } else {
                double height = run->bbox.y1 - run->bbox.y0;
                double line_height = line_y1 - line_y0;
                double overlap_top =
                    run->bbox.y1 < line_y1 ? run->bbox.y1 : line_y1;
                double overlap_bottom =
                    run->bbox.y0 > line_y0 ? run->bbox.y0 : line_y0;
                double overlap = overlap_top - overlap_bottom;
                double shorter = height < line_height ? height : line_height;

                if (height <= 0.0) height = 1.0;
                if (line_height <= 0.0) line_height = 1.0;
                if (shorter <= 0.0) shorter = 1.0;
                if (overlap > 0.5 * shorter) {
                    if (run->bbox.y0 < line_y0) line_y0 = run->bbox.y0;
                    if (run->bbox.y1 > line_y1) line_y1 = run->bbox.y1;
                } else {
                    ++line_id;
                    line_y0 = run->bbox.y0;
                    line_y1 = run->bbox.y1;
                }
            }
            run->line_id = line_id;
        }
        /* Order text runs within each line by their projection along the
         * baseline direction. Extraction order follows the content stream;
         * image/placeholder runs keep their slots. */
        {
            QwPdfViewRun *sorted = (QwPdfViewRun *)malloc(
                page_text.run_count * sizeof(QwPdfViewRun));
            size_t *slots = (size_t *)malloc(page_text.run_count *
                                             sizeof(size_t));
            if (sorted != NULL && slots != NULL) {
                size_t count = 0u;
                size_t k;
                int swapped = 1;
                for (i = 0u; i < page_text.run_count; ++i) {
                    if (runs[i].text != NULL) {
                        slots[count] = i;
                        sorted[count] = runs[i];
                        ++count;
                    }
                }
                while (swapped) {
                    swapped = 0;
                    for (k = 0u; k + 1u < count; ++k) {
                        double dir_a = sqrt(sorted[k].tm_a * sorted[k].tm_a +
                                            sorted[k].tm_b * sorted[k].tm_b);
                        double dir_b = sqrt(sorted[k + 1u].tm_a *
                                                sorted[k + 1u].tm_a +
                                            sorted[k + 1u].tm_b *
                                                sorted[k + 1u].tm_b);
                        double proj_a;
                        double proj_b;
                        int later;
                        if (dir_a <= 0.0 || dir_b <= 0.0) {
                            continue;
                        }
                        proj_a = (sorted[k].origin_x * sorted[k].tm_a +
                                  sorted[k].origin_y * sorted[k].tm_b) / dir_a;
                        proj_b = (sorted[k + 1u].origin_x * sorted[k + 1u].tm_a +
                                  sorted[k + 1u].origin_y *
                                      sorted[k + 1u].tm_b) / dir_b;
                        later = sorted[k].line_id > sorted[k + 1u].line_id ||
                                (sorted[k].line_id == sorted[k + 1u].line_id &&
                                 proj_a > proj_b);
                        if (later) {
                            QwPdfViewRun tmp = sorted[k];
                            sorted[k] = sorted[k + 1u];
                            sorted[k + 1u] = tmp;
                            swapped = 1;
                        }
                    }
                }
                for (k = 0u; k < count; ++k) {
                    runs[slots[k]] = sorted[k];
                }
            }
            free(sorted);
            free(slots);
        }
        out_text->runs = runs;
        out_text->run_count = page_text.run_count;
        out_text->reserved = estimate;
        out_text->owner = doc;
        qw_pdf_view_budget_charge(doc, estimate);
    }
    qw_pdf_clear_font_cache(doc->document);
        qw_arena_destroy(arena);
    return status;
}

void qw_pdf_view_page_text_free(QwPdfViewPageText *text) {
    if (text == NULL) {
        return;
    }
    qw_pdf_view_free_runs(text->runs, text->run_count);
    qw_pdf_view_budget_release(text->owner, text->reserved);
    memset(text, 0, sizeof(*text));
}

static const char *qw_pdf_view_image_media_type(const char *filter) {
    if (filter == NULL) {
        return "application/octet-stream";
    }
    if (strcmp(filter, "DCTDecode") == 0) {
        return "image/jpeg";
    }
    if (strcmp(filter, "JPXDecode") == 0) {
        return "image/jp2";
    }
    if (strcmp(filter, "CCITTFaxDecode") == 0) {
        return "image/ccitt";
    }
    if (strcmp(filter, "JBIG2Decode") == 0) {
        return "image/jbig2";
    }
    return NULL;
}

static int qw_pdf_view_is_image_codec(const char *filter) {
    if (filter == NULL) return 0;
    return strcmp(filter, "DCTDecode") == 0 ||
           strcmp(filter, "JPXDecode") == 0 ||
           strcmp(filter, "CCITTFaxDecode") == 0 ||
           strcmp(filter, "JBIG2Decode") == 0;
}

static size_t qw_pdf_view_filter_count(QwPdfDocument *document,
                                       QwPdfObj *filter_object) {
    size_t count = 0u;

    filter_object = qw_pdf_resolve(document, filter_object);
    if (filter_object == NULL) {
        return 0u;
    }
    if (filter_object->kind == QW_PDF_ARRAY) {
        count = filter_object->value.array.count;
    } else if (filter_object->kind == QW_PDF_NAME) {
        count = 1u;
    }
    return count;
}

static QwPdfObj *qw_pdf_view_filter_at(QwPdfDocument *document,
                                       QwPdfObj *filter_object, size_t index) {
    filter_object = qw_pdf_resolve(document, filter_object);
    if (filter_object == NULL) {
        return NULL;
    }
    if (filter_object->kind == QW_PDF_ARRAY) {
        return qw_pdf_array_get(document, filter_object, index);
    }
    return index == 0u ? filter_object : NULL;
}

static void qw_pdf_view_images_free_items(QwPdfViewImage *items,
                                          size_t count) {
    size_t i;

    if (items == NULL) {
        return;
    }
    for (i = 0u; i < count; ++i) {
        free((void *)items[i].name);
        free((void *)items[i].media_type);
        free((void *)items[i].data);
    }
    free(items);
}


/* Extracts one Image XObject into a malloc-owned entry.
 * Returns 1 on success, 0 when the stream is not an image, -1 on failure. */

/* ---- Minimal ICC matrix/TRC support (RGB input -> sRGB output) ---- */

static uint32_t qw_pdf_icc_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static double qw_pdf_icc_s15(const uint8_t *p) {
    int32_t value = (int32_t)qw_pdf_icc_u32(p);
    return (double)value / 65536.0;
}

static double qw_pdf_icc_clamp(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

static int qw_pdf_icc_find_tag(const uint8_t *data, size_t size,
                               const char *signature, const uint8_t **out,
                               size_t *out_size) {
    uint32_t count;
    uint32_t i;
    if (size < 132u) return 0;
    count = qw_pdf_icc_u32(data + 128);
    if (count > 1024u) return 0;
    for (i = 0u; i < count; ++i) {
        size_t at = 132u + (size_t)i * 12u;
        uint32_t offset;
        uint32_t length;
        if (at + 12u > size) return 0;
        if (memcmp(data + at, signature, 4u) != 0) continue;
        offset = qw_pdf_icc_u32(data + at + 4u);
        length = qw_pdf_icc_u32(data + at + 8u);
        if ((size_t)offset + (size_t)length > size) return 0;
        *out = data + offset;
        *out_size = length;
        return 1;
    }
    return 0;
}

static double qw_pdf_icc_curve(const uint8_t *tag, size_t size, double input) {
    uint32_t count;
    if (tag == NULL || size < 12u) return qw_pdf_icc_clamp(input);
    if (memcmp(tag, "curv", 4u) != 0) return qw_pdf_icc_clamp(input);
    count = qw_pdf_icc_u32(tag + 8u);
    if (count == 0u) {
        return qw_pdf_icc_clamp(input);
    }
    if (count == 1u) {
        double gamma;
        if (size < 14u) return qw_pdf_icc_clamp(input);
        gamma = (double)((tag[12] << 8) | tag[13]) / 256.0;
        if (gamma <= 0.0) return qw_pdf_icc_clamp(input);
        return qw_pdf_icc_clamp(pow(qw_pdf_icc_clamp(input), gamma));
    }
    if (size >= 12u + (size_t)count * 2u) {
        double scaled = qw_pdf_icc_clamp(input) * (double)(count - 1u);
        size_t index = (size_t)scaled;
        double frac = scaled - (double)index;
        double a = (double)((tag[12u + index * 2u] << 8) |
                            tag[12u + index * 2u + 1u]) / 65535.0;
        if (index + 1u >= count) return qw_pdf_icc_clamp(a);
        {
            double b = (double)((tag[12u + (index + 1u) * 2u] << 8) |
                                tag[12u + (index + 1u) * 2u + 1u]) / 65535.0;
            return qw_pdf_icc_clamp(a + (b - a) * frac);
        }
    }
    return qw_pdf_icc_clamp(input);
}

static double qw_pdf_icc_srgb_encode(double value) {
    value = qw_pdf_icc_clamp(value);
    if (value <= 0.0031308) return 12.92 * value;
    return 1.055 * pow(value, 1.0 / 2.4) - 0.055;
}

static int qw_pdf_icc_convert_rgb_mab(uint8_t *rgb, size_t count,
                                       const uint8_t *profile, size_t size);

static void qw_pdf_icc_convert_rgb(uint8_t *samples, size_t count,
                                   const uint8_t *profile, size_t size) {
    const uint8_t *rx;
    const uint8_t *gx;
    const uint8_t *bx;
    const uint8_t *rt;
    const uint8_t *gt;
    const uint8_t *bt;
    size_t rs;
    size_t gs;
    size_t bs;
    size_t rts;
    size_t gts;
    size_t bts;
    double m[9];
    size_t i;
    /* D50-adapted sRGB destination matrix. */
    static const double to_srgb[9] = {
        3.1338561, -1.6168667, -0.4906146,
        -0.9787684, 1.9161415, 0.0334540,
        0.0719453, -0.2289914, 1.4052427
    };
    if (count == 0u || profile == NULL) return;
    if (!qw_pdf_icc_find_tag(profile, size, "rXYZ", &rx, &rs) ||
        !qw_pdf_icc_find_tag(profile, size, "gXYZ", &gx, &gs) ||
        !qw_pdf_icc_find_tag(profile, size, "bXYZ", &bx, &bs) ||
        !qw_pdf_icc_find_tag(profile, size, "rTRC", &rt, &rts) ||
        !qw_pdf_icc_find_tag(profile, size, "gTRC", &gt, &gts) ||
        !qw_pdf_icc_find_tag(profile, size, "bTRC", &bt, &bts)) {
        return;
    }
    if (rs < 20u || gs < 20u || bs < 20u) return;
    m[0] = qw_pdf_icc_s15(rx + 8u);
    m[1] = qw_pdf_icc_s15(gx + 8u);
    m[2] = qw_pdf_icc_s15(bx + 8u);
    m[3] = qw_pdf_icc_s15(rx + 12u);
    m[4] = qw_pdf_icc_s15(gx + 12u);
    m[5] = qw_pdf_icc_s15(bx + 12u);
    m[6] = qw_pdf_icc_s15(rx + 16u);
    m[7] = qw_pdf_icc_s15(gx + 16u);
    m[8] = qw_pdf_icc_s15(bx + 16u);
    for (i = 0u; i < count; ++i) {
        uint8_t *pixel = samples + i * 3u;
        double r = qw_pdf_icc_curve(rt, rts, (double)pixel[0] / 255.0);
        double g = qw_pdf_icc_curve(gt, gts, (double)pixel[1] / 255.0);
        double b = qw_pdf_icc_curve(bt, bts, (double)pixel[2] / 255.0);
        double x = m[0] * r + m[1] * g + m[2] * b;
        double y = m[3] * r + m[4] * g + m[5] * b;
        double z = m[6] * r + m[7] * g + m[8] * b;
        double sr = to_srgb[0] * x + to_srgb[1] * y + to_srgb[2] * z;
        double sg = to_srgb[3] * x + to_srgb[4] * y + to_srgb[5] * z;
        double sb = to_srgb[6] * x + to_srgb[7] * y + to_srgb[8] * z;
        pixel[0] = (uint8_t)(qw_pdf_icc_srgb_encode(sr) * 255.0 + 0.5);
        pixel[1] = (uint8_t)(qw_pdf_icc_srgb_encode(sg) * 255.0 + 0.5);
        pixel[2] = (uint8_t)(qw_pdf_icc_srgb_encode(sb) * 255.0 + 0.5);
    }
}

static int qw_pdf_view_oc_off(QwPdfDocument *document, QwPdfObj *oc,
                              int *out_visible);


static double qw_pdf_lab_inv(double t) {
    double t3 = t * t * t;
    return t3 > 0.008856 ? t3 : (t - 16.0 / 116.0) / 7.787;
}

static uint8_t qw_pdf_lab_srgb(double linear) {
    double encoded;
    if (linear <= 0.0) return 0u;
    if (linear >= 1.0) return 255u;
    encoded = linear <= 0.0031308 ? 12.92 * linear
                                  : 1.055 * pow(linear, 1.0 / 2.4) - 0.055;
    return (uint8_t)(encoded * 255.0 + 0.5);
}

static void qw_pdf_lab_to_rgb(double L, double a, double b,
                              const double white[3], uint8_t out[3]) {
    double fy = (L + 16.0) / 116.0;
    double fx = fy + a / 500.0;
    double fz = fy - b / 200.0;
    double x = qw_pdf_lab_inv(fx) * 0.9642;
    double y = (fy * fy * fy > 0.008856
                    ? fy * fy * fy
                    : (fy - 16.0 / 116.0) / 7.787);
    double z = qw_pdf_lab_inv(fz) * 0.8249;
    static const double to_srgb[9] = {
        3.1338561, -1.6168667, -0.4906146,
        -0.9787684, 1.9161415, 0.0334540,
        0.0719453, -0.2289914, 1.4052427
    };
    out[0] = qw_pdf_lab_srgb(to_srgb[0] * x + to_srgb[1] * y + to_srgb[2] * z);
    out[1] = qw_pdf_lab_srgb(to_srgb[3] * x + to_srgb[4] * y + to_srgb[5] * z);
    out[2] = qw_pdf_lab_srgb(to_srgb[6] * x + to_srgb[7] * y + to_srgb[8] * z);
}


static uint32_t qw_pdf_icc_cmyk_u32(const uint8_t *data) {
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static int qw_pdf_icc_tag(const uint8_t *profile, size_t size,
                          const char *signature, size_t *out_offset,
                          size_t *out_length) {
    uint32_t count;
    uint32_t i;
    if (profile == NULL || size < 132u) {
        return 0;
    }
    count = qw_pdf_icc_cmyk_u32(profile + 128u);
    if (count > (size - 132u) / 12u) {
        return 0;
    }
    for (i = 0u; i < count; ++i) {
        const uint8_t *entry = profile + 132u + (size_t)i * 12u;
        if (memcmp(entry, signature, 4) == 0) {
            uint32_t offset = qw_pdf_icc_cmyk_u32(entry + 4u);
            uint32_t length = qw_pdf_icc_cmyk_u32(entry + 8u);
            if (offset > size || length > size - offset) {
                return 0;
            }
            *out_offset = offset;
            *out_length = length;
            return 1;
        }
    }
    return 0;
}

static double qw_pdf_icc_table(const uint8_t *table, size_t entries,
                               size_t index, double value) {
    double position;
    size_t base;
    double fraction;
    double low;
    double high;
    if (entries == 0u) {
        return value;
    }
    if (entries == 1u) {
        return (double)(((uint32_t)table[0] << 8) | table[1]) / 65535.0;
    }
    position = value * (double)(entries - 1u);
    if (position < 0.0) position = 0.0;
    if (position > (double)(entries - 1u)) position = (double)(entries - 1u);
    base = (size_t)position;
    if (base >= entries - 1u) {
        base = entries - 2u;
    }
    fraction = position - (double)base;
    low = (double)(((uint32_t)table[(index * entries + base) * 2u] << 8) |
                   table[(index * entries + base) * 2u + 1u]) /
          65535.0;
    high = (double)(((uint32_t)table[(index * entries + base + 1u) * 2u] << 8) |
                    table[(index * entries + base + 1u) * 2u + 1u]) /
           65535.0;
    return low + (high - low) * fraction;
}

static void qw_pdf_icc_xyz_to_rgb(double x, double y, double z, uint8_t out[3]) {
    static const double to_srgb[9] = {
        3.1338561, -1.6168667, -0.4906146,
        -0.9787684, 1.9161415, 0.0334540,
        0.0719453, -0.2289914, 1.4052427
    };
    out[0] = qw_pdf_lab_srgb(to_srgb[0] * x + to_srgb[1] * y + to_srgb[2] * z);
    out[1] = qw_pdf_lab_srgb(to_srgb[3] * x + to_srgb[4] * y + to_srgb[5] * z);
    out[2] = qw_pdf_lab_srgb(to_srgb[6] * x + to_srgb[7] * y + to_srgb[8] * z);
}

/* CMYK -> PCS XYZ through an A2B0 mft2 lookup, then to sRGB. Returns 0 when
 * the profile has no usable A2B0 table. */
static int qw_pdf_icc_pcs_is_lab(const uint8_t *profile, size_t size) {
    return size >= 24u && memcmp(profile + 20u, "Lab ", 4) == 0;
}

static int qw_pdf_icc_convert_cmyk_mft1(uint8_t *cmyk, size_t count,
                                        const uint8_t *profile,
                                        size_t size);

static int qw_pdf_icc_convert_cmyk_mab(uint8_t *cmyk, size_t count,
                                       const uint8_t *profile,
                                       size_t size);
static int qw_pdf_icc_convert_cmyk_mba(uint8_t *cmyk, size_t count,
                                       const uint8_t *profile,
                                       size_t size);
static int qw_pdf_icc_convert_cmyk(uint8_t *cmyk, size_t count,
                                   const uint8_t *profile, size_t size) {
    size_t offset = 0u;
    size_t length = 0u;
    const uint8_t *lut;
    size_t in_channels;
    size_t out_channels;
    size_t grid;
    size_t in_entries;
    size_t out_entries;
    const uint8_t *in_tables;
    const uint8_t *clut;
    const uint8_t *out_tables;
    size_t clut_values;
    size_t pixel;

    if (qw_pdf_icc_convert_cmyk_mba(cmyk, count, profile, size)) {
        return 1;
    }
    if (qw_pdf_icc_convert_cmyk_mab(cmyk, count, profile, size)) {
        return 1;
    }
    if (qw_pdf_icc_convert_cmyk_mft1(cmyk, count, profile, size)) {
        return 1;
    }
    if (!qw_pdf_icc_tag(profile, size, "A2B0", &offset, &length)) {
        return 0;
    }
    lut = profile + offset;
    if (length < 52u || memcmp(lut, "mft2", 4) != 0) {
        return 0;
    }
    in_channels = lut[8];
    out_channels = lut[9];
    grid = lut[10];
    in_entries = ((size_t)lut[48] << 8) | lut[49];
    out_entries = ((size_t)lut[50] << 8) | lut[51];
    if (in_channels != 4u || out_channels != 3u || grid < 2u ||
        in_entries < 2u || out_entries < 2u) {
        return 0;
    }
    clut_values = grid * grid * grid * grid * 3u;
    in_tables = lut + 52u;
    clut = in_tables + in_channels * in_entries * 2u;
    out_tables = clut + clut_values * 2u;
    if ((size_t)(out_tables - lut) + out_channels * out_entries * 2u >
        length) {
        return 0;
    }
    for (pixel = 0u; pixel < count; ++pixel) {
        double input[4];
        double base[4];
        double fraction[4];
        size_t low_index[4];
        size_t high_index[4];
        double xyz[3] = {0.0, 0.0, 0.0};
        size_t corner;
        size_t ic;
        size_t oc;
        for (ic = 0u; ic < 4u; ++ic) {
            input[ic] = qw_pdf_icc_table(in_tables, in_entries, ic,
                                         (double)cmyk[pixel * 4u + ic] /
                                             255.0);
            input[ic] *= (double)(grid - 1u);
            base[ic] = floor(input[ic]);
            if (base[ic] > (double)(grid - 2u)) {
                base[ic] = (double)(grid - 2u);
            }
            if (base[ic] < 0.0) base[ic] = 0.0;
            fraction[ic] = input[ic] - base[ic];
            low_index[ic] = (size_t)base[ic];
            high_index[ic] = low_index[ic] + 1u;
        }
        for (corner = 0u; corner < 16u; ++corner) {
            size_t index = 0u;
            double weight = 1.0;
            for (ic = 0u; ic < 4u; ++ic) {
                int use_high = (corner >> ic) & 1;
                size_t coord = use_high ? high_index[ic] : low_index[ic];
                index = index * grid + coord;
                weight *= use_high ? fraction[ic] : (1.0 - fraction[ic]);
            }
            for (oc = 0u; oc < 3u; ++oc) {
                size_t pos = index * 3u + oc;
                uint32_t value =
                    ((uint32_t)clut[pos * 2u] << 8) | clut[pos * 2u + 1u];
                xyz[oc] += weight * (double)value / 65535.0;
            }
        }
        for (oc = 0u; oc < 3u; ++oc) {
            double mapped = qw_pdf_icc_table(out_tables, out_entries, oc,
                                             xyz[oc]);
            xyz[oc] = mapped;
        }
        if (qw_pdf_icc_pcs_is_lab(profile, size)) {
            static const double white[3] = {0.9642, 1.0, 0.8249};
            double L = xyz[0] * 100.0;
            double a = xyz[1] * 255.0 - 128.0;
            double b = xyz[2] * 255.0 - 128.0;
            qw_pdf_lab_to_rgb(L, a, b, white, cmyk + pixel * 3u);
        } else {
            qw_pdf_icc_xyz_to_rgb(xyz[0], xyz[1], xyz[2],
                                  cmyk + pixel * 3u);
        }
    }
    return 1;
}


/* Gray ICC profile: kTRC is either identity (count 0), a gamma (count 1) or a
 * sampled curve. The curve output is PCS luminance, so sRGB encoding is
 * applied once more. Returns 0 when no usable kTRC is present. */
static int qw_pdf_icc_convert_gray(uint8_t *gray, size_t count,
                                   const uint8_t *profile, size_t size) {
    size_t offset = 0u;
    size_t length = 0u;
    const uint8_t *curve;
    uint32_t entries;
    double gamma = 1.0;
    size_t i;

    if (!qw_pdf_icc_tag(profile, size, "kTRC", &offset, &length)) {
        return 0;
    }
    curve = profile + offset;
    if (length < 12u || memcmp(curve, "curv", 4) != 0) {
        return 0;
    }
    entries = qw_pdf_icc_cmyk_u32(curve + 8u);
    if (entries == 1u && length >= 14u) {
        gamma = (double)(((uint32_t)curve[12] << 8) | curve[13]) / 256.0;
        if (gamma <= 0.0) gamma = 1.0;
    } else if (entries > 1u && length >= 12u + (size_t)entries * 2u) {
        /* Sampled curve: used below. */
    } else if (entries != 0u) {
        return 0;
    }
    for (i = 0u; i < count; ++i) {
        double t = (double)gray[i] / 255.0;
        double linear;
        if (entries == 0u) {
            linear = t;
        } else if (entries == 1u) {
            linear = pow(t, gamma);
        } else {
            double position = t * (double)(entries - 1u);
            size_t base = (size_t)position;
            double fraction;
            double low;
            double high;
            if (base >= entries - 1u) base = entries - 2u;
            fraction = position - (double)base;
            low = (double)(((uint32_t)curve[12u + base * 2u] << 8) |
                           curve[12u + base * 2u + 1u]) /
                  65535.0;
            high = (double)(((uint32_t)curve[12u + (base + 1u) * 2u] << 8) |
                            curve[12u + (base + 1u) * 2u + 1u]) /
                   65535.0;
            linear = low + (high - low) * fraction;
        }
        gray[i] = qw_pdf_lab_srgb(linear);
    }
    return 1;
}


static double qw_pdf_cal_component(QwPdfDocument *document, QwPdfObj *dict,
                                   const char *key, size_t index,
                                   double fallback) {
    QwPdfObj *value = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, key));
    if (value == NULL) {
        return fallback;
    }
    if (value->kind == QW_PDF_ARRAY) {
        return qw_pdf_obj_number(
            document, qw_pdf_array_get(document, value, index), fallback);
    }
    return qw_pdf_obj_number(document, value, fallback);
}

/* CalRGB: linearise each component with /Gamma, apply /Matrix, normalise the
 * /WhitePoint onto D50 and encode to sRGB. */
static void qw_pdf_calrgb_convert(uint8_t *samples, size_t count,
                                  QwPdfDocument *document, QwPdfObj *dict) {
    double white[3] = {0.9505, 1.0, 1.089};
    double matrix[9] = {1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0};
    double gamma[3] = {1.0, 1.0, 1.0};
    QwPdfObj *white_obj = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, "WhitePoint"));
    QwPdfObj *matrix_obj = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, "Matrix"));
    QwPdfObj *gamma_obj = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, "Gamma"));
    size_t i;

    if (white_obj != NULL && white_obj->kind == QW_PDF_ARRAY &&
        white_obj->value.array.count == 3u) {
        size_t c;
        for (c = 0u; c < 3u; ++c) {
            white[c] = qw_pdf_obj_number(
                document, qw_pdf_array_get(document, white_obj, c), white[c]);
        }
    }
    if (matrix_obj != NULL && matrix_obj->kind == QW_PDF_ARRAY &&
        matrix_obj->value.array.count == 9u) {
        size_t c;
        for (c = 0u; c < 9u; ++c) {
            matrix[c] = qw_pdf_obj_number(
                document, qw_pdf_array_get(document, matrix_obj, c), 0.0);
        }
    }
    if (gamma_obj != NULL) {
        if (gamma_obj->kind == QW_PDF_ARRAY &&
            gamma_obj->value.array.count == 3u) {
            size_t c;
            for (c = 0u; c < 3u; ++c) {
                gamma[c] = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, gamma_obj, c), 1.0);
                if (gamma[c] <= 0.0) gamma[c] = 1.0;
            }
        } else {
            double single = qw_pdf_obj_number(document, gamma_obj, 1.0);
            if (single <= 0.0) single = 1.0;
            gamma[0] = gamma[1] = gamma[2] = single;
        }
    }
    for (i = 0u; i < count; ++i) {
        double linear[3];
        double xyz[3];
        size_t c;
        for (c = 0u; c < 3u; ++c) {
            linear[c] = pow((double)samples[i * 3u + c] / 255.0, gamma[c]);
        }
        for (c = 0u; c < 3u; ++c) {
            xyz[c] = matrix[c * 3u] * linear[0] +
                     matrix[c * 3u + 1u] * linear[1] +
                     matrix[c * 3u + 2u] * linear[2];
        }
        xyz[0] *= 0.9642 / (white[0] > 0.0 ? white[0] : 0.9642);
        xyz[1] *= 1.0 / (white[1] > 0.0 ? white[1] : 1.0);
        xyz[2] *= 0.8249 / (white[2] > 0.0 ? white[2] : 0.8249);
        qw_pdf_icc_xyz_to_rgb(xyz[0], xyz[1], xyz[2], samples + i * 3u);
    }
}


/* CalGray: linearise with /Gamma, treat Y as luminance and derive X/Z from
 * the /WhitePoint chromaticity, then normalise onto D50 and encode to sRGB. */
static void qw_pdf_calgray_convert(const uint8_t *gray, uint8_t *rgb,
                                   size_t count,
                                   QwPdfDocument *document, QwPdfObj *dict) {
    double white[3] = {0.9505, 1.0, 1.089};
    double gamma = 1.0;
    QwPdfObj *white_obj = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, "WhitePoint"));
    QwPdfObj *gamma_obj = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, dict, "Gamma"));
    size_t i;

    if (white_obj != NULL && white_obj->kind == QW_PDF_ARRAY &&
        white_obj->value.array.count == 3u) {
        size_t c;
        for (c = 0u; c < 3u; ++c) {
            white[c] = qw_pdf_obj_number(
                document, qw_pdf_array_get(document, white_obj, c), white[c]);
        }
    }
    if (gamma_obj != NULL) {
        gamma = qw_pdf_obj_number(document, gamma_obj, 1.0);
        if (gamma <= 0.0) gamma = 1.0;
    }
    for (i = 0u; i < count; ++i) {
        double y = pow((double)gray[i] / 255.0, gamma);
        double wy = white[1] > 0.0 ? white[1] : 1.0;
        double xyz[3];
        xyz[0] = 0.9642 * y / wy;
        xyz[1] = y / wy;
        xyz[2] = 0.8249 * y / wy;
        qw_pdf_icc_xyz_to_rgb(xyz[0], xyz[1], xyz[2], rgb + i * 3u);
    }
}


/* CMYK -> PCS through an A2B0 mft1 (8-bit CLUT, no tables). */
static int qw_pdf_icc_convert_cmyk_mft1(uint8_t *cmyk, size_t count,
                                        const uint8_t *profile,
                                        size_t size) {
    size_t offset = 0u;
    size_t length = 0u;
    const uint8_t *lut;
    size_t in_channels;
    size_t out_channels;
    size_t grid;
    const uint8_t *clut;
    size_t clut_values;
    size_t pixel;

    if (!qw_pdf_icc_tag(profile, size, "A2B0", &offset, &length)) {
        return 0;
    }
    lut = profile + offset;
    if (length < 48u || memcmp(lut, "mft1", 4) != 0) {
        return 0;
    }
    in_channels = lut[8];
    out_channels = lut[9];
    grid = lut[10];
    if (in_channels != 4u || out_channels != 3u || grid < 2u) {
        return 0;
    }
    clut_values = grid * grid * grid * grid * 3u;
    clut = lut + 48u;
    if ((size_t)(clut - lut) + clut_values > length) {
        return 0;
    }
    for (pixel = 0u; pixel < count; ++pixel) {
        double input[4];
        size_t low_index[4];
        size_t high_index[4];
        double fraction[4];
        double xyz[3] = {0.0, 0.0, 0.0};
        size_t corner;
        size_t ic;
        size_t oc;
        for (ic = 0u; ic < 4u; ++ic) {
            double scaled = (double)cmyk[pixel * 4u + ic] / 255.0 *
                            (double)(grid - 1u);
            double base = floor(scaled);
            if (base > (double)(grid - 2u)) base = (double)(grid - 2u);
            if (base < 0.0) base = 0.0;
            low_index[ic] = (size_t)base;
            high_index[ic] = low_index[ic] + 1u;
            fraction[ic] = scaled - base;
        }
        for (corner = 0u; corner < 16u; ++corner) {
            size_t index = 0u;
            double weight = 1.0;
            for (ic = 0u; ic < 4u; ++ic) {
                int use_high = (corner >> ic) & 1;
                size_t coord = use_high ? high_index[ic] : low_index[ic];
                index = index * grid + coord;
                weight *= use_high ? fraction[ic] : (1.0 - fraction[ic]);
            }
            for (oc = 0u; oc < 3u; ++oc) {
                xyz[oc] += weight *
                           ((double)clut[index * 3u + oc] / 255.0);
            }
        }
        if (qw_pdf_icc_pcs_is_lab(profile, size)) {
            static const double white[3] = {0.9642, 1.0, 0.8249};
            qw_pdf_lab_to_rgb(xyz[0] * 100.0, xyz[1] * 255.0 - 128.0,
                              xyz[2] * 255.0 - 128.0, white,
                              cmyk + pixel * 3u);
        } else {
            qw_pdf_icc_xyz_to_rgb(xyz[0], xyz[1], xyz[2],
                                  cmyk + pixel * 3u);
        }
    }
    return 1;
}


static double qw_pdf_icc_curve16(const uint8_t *curve, size_t available,
                               double value) {
    uint32_t entries;
    if (curve == NULL || available < 12u) {
        return value;
    }
    if (memcmp(curve, "curv", 4) != 0) {
        return value;
    }
    entries = qw_pdf_icc_cmyk_u32(curve + 8u);
    if (entries == 0u) {
        return value;
    }
    if (entries == 1u && available >= 14u) {
        double gamma = (double)(((uint32_t)curve[12] << 8) | curve[13]) / 256.0;
        return gamma > 0.0 ? pow(value, gamma) : value;
    }
    if ((size_t)entries * 2u + 12u > available) {
        return value;
    }
    {
        double position = value * (double)(entries - 1u);
        size_t base = (size_t)position;
        double fraction;
        double low;
        double high;
        if (base >= entries - 1u) base = entries - 2u;
        fraction = position - (double)base;
        low = (double)(((uint32_t)curve[12u + base * 2u] << 8) |
                       curve[12u + base * 2u + 1u]) /
              65535.0;
        high = (double)(((uint32_t)curve[12u + (base + 1u) * 2u] << 8) |
                        curve[12u + (base + 1u) * 2u + 1u]) /
               65535.0;
        return low + (high - low) * fraction;
    }
}

/* RGB -> PCS through a 3-input mAB tag. Supports the A curves, the 3D CLUT,
 * the M curves, the optional 3x3 matrix and the B curves, i.e. the full
 * lut16Type pipeline for three-component device spaces. */
static int qw_pdf_icc_convert_rgb_mab(uint8_t *rgb, size_t count,
                                      const uint8_t *profile, size_t size) {
    size_t offset;
    size_t length;
    const uint8_t *lut;
    size_t in_channels;
    size_t out_channels;
    uint32_t b_offset;
    uint32_t matrix_offset;
    uint32_t m_offset;
    uint32_t clut_offset;
    uint32_t a_offset;
    const uint8_t *clut;
    uint8_t grid[3];
    const uint8_t *values;
    const uint8_t *a_curve[3] = {NULL, NULL, NULL};
    const uint8_t *m_curve[3] = {NULL, NULL, NULL};
    const uint8_t *b_curve[3] = {NULL, NULL, NULL};
    size_t a_available[3] = {0u, 0u, 0u};
    size_t m_available[3] = {0u, 0u, 0u};
    size_t b_available[3] = {0u, 0u, 0u};
    double matrix[9];
    size_t c;
    size_t pixel;

    if (rgb == NULL || count == 0u || profile == NULL) return 0;
    if (!qw_pdf_icc_tag(profile, size, "A2B0", &offset, &length)) return 0;
    lut = profile + offset;
    if (length < 32u || memcmp(lut, "mAB ", 4) != 0) return 0;
    in_channels = lut[8];
    out_channels = lut[9];
    if (in_channels != 3u || out_channels != 3u) return 0;
    b_offset = qw_pdf_icc_cmyk_u32(lut + 12u);
    matrix_offset = qw_pdf_icc_cmyk_u32(lut + 16u);
    m_offset = qw_pdf_icc_cmyk_u32(lut + 20u);
    clut_offset = qw_pdf_icc_cmyk_u32(lut + 24u);
    a_offset = qw_pdf_icc_cmyk_u32(lut + 28u);
    if (clut_offset == 0u) return 0;
    if (matrix_offset != 0u && qw_pdf_icc_pcs_is_lab(profile, size)) {
        return 0;
    }
    for (c = 0u; c < 3u; ++c) {
        if (b_offset != 0u) {
            uint32_t curve_offset =
                qw_pdf_icc_cmyk_u32(lut + b_offset + c * 4u);
            if (curve_offset != 0u) {
                if ((size_t)curve_offset + 12u > length) return 0;
                b_curve[c] = lut + curve_offset;
                b_available[c] = length - curve_offset;
            }
        }
        if (m_offset != 0u) {
            uint32_t curve_offset =
                qw_pdf_icc_cmyk_u32(lut + m_offset + c * 4u);
            if (curve_offset != 0u) {
                if ((size_t)curve_offset + 12u > length) return 0;
                m_curve[c] = lut + curve_offset;
                m_available[c] = length - curve_offset;
            }
        }
        if (a_offset != 0u) {
            uint32_t curve_offset =
                qw_pdf_icc_cmyk_u32(lut + a_offset + c * 4u);
            if (curve_offset != 0u) {
                if ((size_t)curve_offset + 12u > length) return 0;
                a_curve[c] = lut + curve_offset;
                a_available[c] = length - curve_offset;
            }
        }
    }
    for (c = 0u; c < 9u; ++c) matrix[c] = 0.0;
    matrix[0] = 1.0;
    matrix[4] = 1.0;
    matrix[8] = 1.0;
    if (matrix_offset != 0u) {
        size_t k;
        if ((size_t)matrix_offset + 36u > length) return 0;
        for (k = 0u; k < 9u; ++k) {
            matrix[k] = qw_pdf_icc_s15(lut + matrix_offset + k * 4u);
        }
    }
    clut = lut + clut_offset;
    grid[0] = clut[0];
    grid[1] = clut[1];
    grid[2] = clut[2];
    if (grid[0] < 2u || grid[1] < 2u || grid[2] < 2u) return 0;
    if (clut[3] != 2u) return 0;
    values = clut + 4u;
    if ((size_t)(values - lut) + (size_t)grid[0] * grid[1] * grid[2] * 3u * 2u >
        length) {
        return 0;
    }
    for (pixel = 0u; pixel < count; ++pixel) {
        double scaled[3];
        size_t low[3];
        size_t high[3];
        double fraction[3];
        double pcs[3] = {0.0, 0.0, 0.0};
        double xyz[3];
        size_t corner;
        for (c = 0u; c < 3u; ++c) {
            double sample = (double)rgb[pixel * 3u + c] / 255.0;
            double base;
            if (a_curve[c] != NULL) {
                sample = qw_pdf_icc_curve16(a_curve[c], a_available[c],
                                            sample);
            }
            scaled[c] = sample * (double)(grid[c] - 1u);
            base = floor(scaled[c]);
            if (base > (double)(grid[c] - 2u)) base = (double)(grid[c] - 2u);
            if (base < 0.0) base = 0.0;
            low[c] = (size_t)base;
            high[c] = low[c] + 1u;
            fraction[c] = scaled[c] - base;
        }
        for (corner = 0u; corner < 8u; ++corner) {
            size_t index = 0u;
            double weight = 1.0;
            for (c = 0u; c < 3u; ++c) {
                int use_high = (corner >> c) & 1;
                size_t coord = use_high ? high[c] : low[c];
                index = index * (size_t)grid[c] + coord;
                weight *= use_high ? fraction[c] : (1.0 - fraction[c]);
            }
            for (c = 0u; c < 3u; ++c) {
                size_t pos = index * 3u + c;
                uint32_t value =
                    ((uint32_t)values[pos * 2u] << 8) | values[pos * 2u + 1u];
                pcs[c] += weight * (double)value / 65535.0;
            }
        }
        for (c = 0u; c < 3u; ++c) {
            if (m_curve[c] != NULL) {
                pcs[c] = qw_pdf_icc_curve16(m_curve[c], m_available[c],
                                            pcs[c]);
            }
        }
        xyz[0] = matrix[0] * pcs[0] + matrix[1] * pcs[1] + matrix[2] * pcs[2];
        xyz[1] = matrix[3] * pcs[0] + matrix[4] * pcs[1] + matrix[5] * pcs[2];
        xyz[2] = matrix[6] * pcs[0] + matrix[7] * pcs[1] + matrix[8] * pcs[2];
        for (c = 0u; c < 3u; ++c) {
            if (b_curve[c] != NULL) {
                xyz[c] = qw_pdf_icc_curve16(b_curve[c], b_available[c],
                                            xyz[c]);
            }
        }
        if (qw_pdf_icc_pcs_is_lab(profile, size)) {
            static const double white[3] = {0.9642, 1.0, 0.8249};
            qw_pdf_lab_to_rgb(xyz[0] * 100.0, xyz[1] * 255.0 - 128.0,
                              xyz[2] * 255.0 - 128.0, white,
                              rgb + pixel * 3u);
        } else {
            qw_pdf_icc_xyz_to_rgb(xyz[0], xyz[1], xyz[2],
                                  rgb + pixel * 3u);
        }
    }
    return 1;
}

/* CMYK -> PCS through an A2B0 mAB (lut16Type) tag. Only the B curves plus the
 * CLUT are honoured; profiles that need A/M curves or a matrix are left to the
 * fallback path. */
static int qw_pdf_icc_convert_cmyk_mab(uint8_t *cmyk, size_t count,
                                       const uint8_t *profile, size_t size) {
    size_t offset = 0u;
    size_t length = 0u;
    const uint8_t *lut;
    size_t in_channels;
    size_t out_channels;
    uint32_t b_offset;
    uint32_t matrix_offset;
    uint32_t m_offset;
    uint32_t clut_offset;
    uint32_t a_offset;
    const uint8_t *clut;
    uint8_t grid[4];
    uint8_t precision;
    const uint8_t *values;
    size_t clut_values;
    size_t pixel;
    const uint8_t *b_curve[3] = {NULL, NULL, NULL};
    size_t b_available[3] = {0u, 0u, 0u};
    const uint8_t *a_curve[4] = {NULL, NULL, NULL, NULL};
    size_t a_available[4] = {0u, 0u, 0u, 0u};
    const uint8_t *m_curve[3] = {NULL, NULL, NULL};
    size_t m_available[3] = {0u, 0u, 0u};

    if (!qw_pdf_icc_tag(profile, size, "A2B0", &offset, &length)) {
        return 0;
    }
    lut = profile + offset;
    if (length < 32u || memcmp(lut, "mAB ", 4) != 0) {
        return 0;
    }
    in_channels = lut[8];
    out_channels = lut[9];
    b_offset = qw_pdf_icc_cmyk_u32(lut + 12u);
    matrix_offset = qw_pdf_icc_cmyk_u32(lut + 16u);
    m_offset = qw_pdf_icc_cmyk_u32(lut + 20u);
    clut_offset = qw_pdf_icc_cmyk_u32(lut + 24u);
    a_offset = qw_pdf_icc_cmyk_u32(lut + 28u);
    if (in_channels != 4u || out_channels != 3u || clut_offset == 0u ||
        matrix_offset != 0u) {
        return 0;
    }
    if (m_offset != 0u) {
        size_t c;
        if ((size_t)m_offset + out_channels * 4u > length) {
            return 0;
        }
        for (c = 0u; c < out_channels; ++c) {
            uint32_t curve_offset =
                qw_pdf_icc_cmyk_u32(lut + m_offset + c * 4u);
            if (curve_offset == 0u) {
                continue;
            }
            if ((size_t)curve_offset + 12u > length) {
                return 0;
            }
            m_curve[c] = lut + curve_offset;
            m_available[c] = length - curve_offset;
        }
    }
    if (a_offset != 0u) {
        size_t c;
        if ((size_t)a_offset + 4u * 4u > length) {
            return 0;
        }
        for (c = 0u; c < 4u; ++c) {
            uint32_t curve_offset = qw_pdf_icc_cmyk_u32(lut + a_offset + c * 4u);
            if (curve_offset == 0u) {
                continue;
            }
            if ((size_t)curve_offset + 12u > length) {
                return 0;
            }
            a_curve[c] = lut + curve_offset;
            a_available[c] = length - curve_offset;
        }
    }
    if ((size_t)b_offset + 12u * out_channels > length ||
        (size_t)clut_offset + 5u > length) {
        return 0;
    }
    if (b_offset != 0u) {
        for (size_t c = 0u; c < out_channels; ++c) {
            uint32_t curve_offset =
                qw_pdf_icc_cmyk_u32(lut + b_offset + c * 4u);
            if (curve_offset == 0u) {
                continue;
            }
            if ((size_t)curve_offset + 12u > length) {
                return 0;
            }
            b_curve[c] = lut + curve_offset;
            b_available[c] = length - curve_offset;
        }
    }
    clut = lut + clut_offset;
    memcpy(grid, clut, 4u);
    if (grid[0] < 2u || grid[1] < 2u || grid[2] < 2u || grid[3] < 2u) {
        return 0;
    }
    precision = clut[4];
    if (precision != 2u) {
        return 0;
    }
    values = clut + 5u;
    clut_values = (size_t)grid[0] * grid[1] * grid[2] * grid[3] * 3u;
    if ((size_t)(values - lut) + clut_values * 2u > length) {
        return 0;
    }
    for (pixel = 0u; pixel < count; ++pixel) {
        double input[4];
        size_t low_index[4];
        size_t high_index[4];
        double fraction[4];
        double pcs[3] = {0.0, 0.0, 0.0};
        size_t corner;
        size_t c;
        size_t oc;
        for (c = 0u; c < 4u; ++c) {
            double sample = (double)cmyk[pixel * 4u + c] / 255.0;
            double scaled;
            double base;
            if (a_curve[c] != NULL) {
                sample = qw_pdf_icc_curve16(a_curve[c], a_available[c],
                                           sample);
            }
            scaled = sample * (double)(grid[c] - 1u);
            base = floor(scaled);
            if (base > (double)(grid[c] - 2u)) base = (double)(grid[c] - 2u);
            if (base < 0.0) base = 0.0;
            low_index[c] = (size_t)base;
            high_index[c] = low_index[c] + 1u;
            fraction[c] = scaled - base;
        }
        for (corner = 0u; corner < 16u; ++corner) {
            size_t index = 0u;
            double weight = 1.0;
            for (c = 0u; c < 4u; ++c) {
                int use_high = (corner >> c) & 1;
                size_t coord = use_high ? high_index[c] : low_index[c];
                index = index * (size_t)grid[c] + coord;
                weight *= use_high ? fraction[c] : (1.0 - fraction[c]);
            }
            for (oc = 0u; oc < 3u; ++oc) {
                size_t pos = (index * 3u + oc) * 2u;
                uint32_t raw = ((uint32_t)values[pos] << 8) | values[pos + 1u];
                pcs[oc] += weight * (double)raw / 65535.0;
            }
        }
        for (oc = 0u; oc < 3u; ++oc) {
            if (m_curve[oc] != NULL) {
                pcs[oc] = qw_pdf_icc_curve16(m_curve[oc], m_available[oc],
                                             pcs[oc]);
            }
            pcs[oc] = qw_pdf_icc_curve16(b_curve[oc], b_available[oc], pcs[oc]);
            if (pcs[oc] < 0.0) pcs[oc] = 0.0;
            if (pcs[oc] > 1.0) pcs[oc] = 1.0;
        }
        if (qw_pdf_icc_pcs_is_lab(profile, size)) {
            static const double white[3] = {0.9642, 1.0, 0.8249};
            qw_pdf_lab_to_rgb(pcs[0] * 100.0, pcs[1] * 255.0 - 128.0,
                              pcs[2] * 255.0 - 128.0, white,
                              cmyk + pixel * 3u);
        } else {
            qw_pdf_icc_xyz_to_rgb(pcs[0], pcs[1], pcs[2],
                                  cmyk + pixel * 3u);
        }
    }
    return 1;
}


/* CMYK -> PCS through an A2B0 mBA (lut8Type) tag: optional 256-entry B
 * tables plus an 8-bit CLUT. A/M curves and the matrix are not applied. */
static int qw_pdf_icc_convert_cmyk_mba(uint8_t *cmyk, size_t count,
                                       const uint8_t *profile, size_t size) {
    size_t offset = 0u;
    size_t length = 0u;
    const uint8_t *lut;
    size_t in_channels;
    size_t out_channels;
    uint32_t b_offset;
    uint32_t matrix_offset;
    uint32_t m_offset;
    uint32_t clut_offset;
    uint32_t a_offset;
    const uint8_t *b_table[3] = {NULL, NULL, NULL};
    const uint8_t *m_table[3] = {NULL, NULL, NULL};
    const uint8_t *a_table[4] = {NULL, NULL, NULL, NULL};
    const uint8_t *clut;
    uint8_t grid[4];
    const uint8_t *values;
    size_t clut_values;
    size_t pixel;

    if (!qw_pdf_icc_tag(profile, size, "A2B0", &offset, &length)) {
        return 0;
    }
    lut = profile + offset;
    if (length < 32u || memcmp(lut, "mBA ", 4) != 0) {
        return 0;
    }
    in_channels = lut[8];
    out_channels = lut[9];
    b_offset = qw_pdf_icc_cmyk_u32(lut + 12u);
    matrix_offset = qw_pdf_icc_cmyk_u32(lut + 16u);
    m_offset = qw_pdf_icc_cmyk_u32(lut + 20u);
    clut_offset = qw_pdf_icc_cmyk_u32(lut + 24u);
    a_offset = qw_pdf_icc_cmyk_u32(lut + 28u);
    if (in_channels != 4u || out_channels != 3u || clut_offset == 0u ||
        matrix_offset != 0u) {
        return 0;
    }
    if (a_offset != 0u) {
        size_t c;
        if ((size_t)a_offset + 4u * 4u > length) {
            return 0;
        }
        for (c = 0u; c < 4u; ++c) {
            uint32_t table_offset =
                qw_pdf_icc_cmyk_u32(lut + a_offset + c * 4u);
            if (table_offset == 0u) {
                continue;
            }
            if ((size_t)table_offset + 256u > length) {
                return 0;
            }
            a_table[c] = lut + table_offset;
        }
    }
    if (m_offset != 0u) {
        size_t c;
        if ((size_t)m_offset + out_channels * 4u > length) {
            return 0;
        }
        for (c = 0u; c < out_channels; ++c) {
            uint32_t table_offset =
                qw_pdf_icc_cmyk_u32(lut + m_offset + c * 4u);
            if (table_offset == 0u) {
                continue;
            }
            if ((size_t)table_offset + 256u > length) {
                return 0;
            }
            m_table[c] = lut + table_offset;
        }
    }
    if ((size_t)clut_offset + 17u > length) {
        return 0;
    }
    if (b_offset != 0u) {
        size_t c;
        if ((size_t)b_offset + out_channels * 4u > length) {
            return 0;
        }
        for (c = 0u; c < out_channels; ++c) {
            uint32_t table_offset =
                qw_pdf_icc_cmyk_u32(lut + b_offset + c * 4u);
            if (table_offset == 0u) {
                continue;
            }
            if ((size_t)table_offset + 256u > length) {
                return 0;
            }
            b_table[c] = lut + table_offset;
        }
    }
    clut = lut + clut_offset;
    memcpy(grid, clut, 4u);
    if (grid[0] < 2u || grid[1] < 2u || grid[2] < 2u || grid[3] < 2u) {
        return 0;
    }
    if (clut[4] != 0u) {
        return 0;
    }
    values = clut + 5u;
    clut_values = (size_t)grid[0] * grid[1] * grid[2] * grid[3] * 3u;
    if ((size_t)(values - lut) + clut_values > length) {
        return 0;
    }
    for (pixel = 0u; pixel < count; ++pixel) {
        double input[4];
        size_t low_index[4];
        size_t high_index[4];
        double fraction[4];
        double pcs[3] = {0.0, 0.0, 0.0};
        size_t corner;
        size_t c;
        size_t oc;
        for (c = 0u; c < 4u; ++c) {
            double sample = (double)cmyk[pixel * 4u + c] / 255.0;
            if (a_table[c] != NULL) {
                sample = (double)a_table[c][cmyk[pixel * 4u + c]] / 255.0;
            }
            {
                double scaled = sample * (double)(grid[c] - 1u);
                double base = floor(scaled);
                if (base > (double)(grid[c] - 2u)) {
                    base = (double)(grid[c] - 2u);
                }
                if (base < 0.0) base = 0.0;
                low_index[c] = (size_t)base;
                high_index[c] = low_index[c] + 1u;
                fraction[c] = scaled - base;
            }
        }
        for (corner = 0u; corner < 16u; ++corner) {
            size_t index = 0u;
            double weight = 1.0;
            for (c = 0u; c < 4u; ++c) {
                int use_high = (corner >> c) & 1;
                size_t coord = use_high ? high_index[c] : low_index[c];
                index = index * (size_t)grid[c] + coord;
                weight *= use_high ? fraction[c] : (1.0 - fraction[c]);
            }
            for (oc = 0u; oc < 3u; ++oc) {
                pcs[oc] += weight *
                           ((double)values[index * 3u + oc] / 255.0);
            }
        }
        for (oc = 0u; oc < 3u; ++oc) {
            if (m_table[oc] != NULL) {
                size_t index = (size_t)(pcs[oc] * 255.0);
                if (index > 255u) index = 255u;
                pcs[oc] = (double)m_table[oc][index] / 255.0;
            }
            if (b_table[oc] != NULL) {
                size_t index = (size_t)(pcs[oc] * 255.0);
                if (index > 255u) index = 255u;
                pcs[oc] = (double)b_table[oc][index] / 255.0;
            }
        }
        if (qw_pdf_icc_pcs_is_lab(profile, size)) {
            static const double white[3] = {0.9642, 1.0, 0.8249};
            qw_pdf_lab_to_rgb(pcs[0] * 100.0, pcs[1] * 255.0 - 128.0,
                              pcs[2] * 255.0 - 128.0, white,
                              cmyk + pixel * 3u);
        } else {
            qw_pdf_icc_xyz_to_rgb(pcs[0], pcs[1], pcs[2],
                                  cmyk + pixel * 3u);
        }
    }
    return 1;
}

static int qw_pdf_view_image_from_stream(QwPdfDocument *document,
                                         const char *name, QwPdfObj *stream,
                                         QwPdfViewImage *out) {
    QwPdfObj *subtype;
    QwPdfObj *filter_object;
    QwPdfObj *width_object;
    QwPdfObj *height_object;
    QwPdfObj *bits_object;
    QwPdfObj *color_object;
    const char *subtype_name;
    const char *color_name;
    const char *codec = NULL;
    size_t filter_count;
    size_t codec_index = 0u;
    size_t general_filters = 0u;
    QwBuffer buffer;
    QwError error;
    const uint8_t *payload = NULL;
    size_t payload_size = 0u;
    uint8_t *copy;
    QwStatus status;

    if (document == NULL || stream == NULL || stream->kind != QW_PDF_STREAM ||
        out == NULL) {
        return 0;
    }
    subtype = qw_pdf_stream_dict_get(document, stream, "Subtype");
    subtype_name = qw_pdf_obj_name(document, subtype);
    if (subtype_name == NULL || strcmp(subtype_name, "Image") != 0) {
        return 0;
    }
    filter_object = qw_pdf_stream_dict_get(document, stream, "Filter");
    filter_count = qw_pdf_view_filter_count(document, filter_object);
    for (size_t f = 0u; f < filter_count; ++f) {
        const char *filter_name = qw_pdf_obj_name(
            document, qw_pdf_view_filter_at(document, filter_object, f));
        if (qw_pdf_view_is_image_codec(filter_name)) {
            codec = qw_pdf_view_image_media_type(filter_name);
            codec_index = f;
            break;
        }
    }
    general_filters = codec != NULL ? codec_index : filter_count;

    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    if (codec != NULL && general_filters == 0u) {
        payload = qw_pdf_stream_raw(document, stream, &payload_size);
        if (payload == NULL) {
            payload_size = 0u;
        }
        status = QW_STATUS_OK;
    } else if (codec != NULL) {
        status = qw_pdf_stream_decode_partial(document, stream, general_filters,
                                              &buffer, &error);
        payload = buffer.data;
        payload_size = buffer.size;
    } else {
        status = qw_pdf_stream_decode(document, stream, &buffer, &error);
        payload = buffer.data;
        payload_size = buffer.size;
    }
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return -1;
    }
    if (payload_size == 0u || payload == NULL) {
        qw_buffer_free(&buffer);
        return 0;
    }
    copy = (uint8_t *)malloc(payload_size);
    if (copy == NULL) {
        qw_buffer_free(&buffer);
        return -1;
    }
    memcpy(copy, payload, payload_size);
    qw_buffer_free(&buffer);

    memset(out, 0, sizeof(*out));
    out->name = qw_pdf_view_strdup(name);
    out->media_type =
        qw_pdf_view_strdup(codec != NULL ? codec : "application/octet-stream");
    out->is_encoded = codec != NULL ? 1 : 0;
    width_object = qw_pdf_stream_dict_get(document, stream, "Width");
    height_object = qw_pdf_stream_dict_get(document, stream, "Height");
    bits_object = qw_pdf_stream_dict_get(document, stream, "BitsPerComponent");
    color_object = qw_pdf_stream_dict_get(document, stream, "ColorSpace");
    out->width = (uint32_t)qw_pdf_obj_int(document, width_object, 0);
    out->height = (uint32_t)qw_pdf_obj_int(document, height_object, 0);
    out->bits_per_component = (int)qw_pdf_obj_int(document, bits_object, 8);
    color_object = qw_pdf_resolve(document, color_object);
    if (color_object != NULL && color_object->kind == QW_PDF_ARRAY) {
        QwPdfObj *space_array = color_object;
        QwPdfObj *head = qw_pdf_resolve(
            document, qw_pdf_array_get(document, space_array, 0u));
        color_name = qw_pdf_obj_name(document, head);
        if (color_name != NULL && strcmp(color_name, "Indexed") == 0) {
            QwPdfObj *base = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 1u));
            QwPdfObj *lookup = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 3u));
            const char *base_name = NULL;
            int base_components = 1;
            if (base != NULL && base->kind == QW_PDF_ARRAY) {
                base_name = qw_pdf_obj_name(
                    document, qw_pdf_array_get(document, base, 0u));
            } else if (base != NULL) {
                base_name = qw_pdf_obj_name(document, base);
            }
            if (base_name != NULL &&
                (strcmp(base_name, "DeviceRGB") == 0 ||
                 strcmp(base_name, "CalRGB") == 0)) {
                base_components = 3;
            } else if (base_name != NULL &&
                       strcmp(base_name, "DeviceCMYK") == 0) {
                base_components = 4;
            }
            {
                uint8_t *palette = NULL;
                size_t palette_size = 0u;
                QwBuffer palette_buffer;
                int palette_from_stream = 0;
                qw_buffer_init(&palette_buffer);
                if (lookup != NULL && lookup->kind == QW_PDF_STRING) {
                    palette = lookup->value.string.data;
                    palette_size = lookup->value.string.size;
                } else if (lookup != NULL && lookup->kind == QW_PDF_STREAM) {
                    QwError palette_error;
                    qw_error_clear(&palette_error);
                    if (qw_pdf_stream_decode(document, lookup,
                                             &palette_buffer,
                                             &palette_error) == QW_STATUS_OK) {
                        palette = palette_buffer.data;
                        palette_size = palette_buffer.size;
                        palette_from_stream = 1;
                    }
                }
                if (palette != NULL && out->width > 0u && out->height > 0u) {
                    size_t count = (size_t)out->width * out->height;
                    uint8_t *rgb = (uint8_t *)malloc(count * 3u);
                    int bits = out->bits_per_component;
                    size_t i;
                    if (rgb == NULL) {
                        if (palette_from_stream) qw_buffer_free(
                            &palette_buffer);
                        free(copy);
                        return -1;
                    }
                    for (i = 0u; i < count; ++i) {
                        size_t index = 0u;
                        if (bits == 8) {
                            if (i < payload_size) {
                                index = ((const uint8_t *)copy)[i];
                            }
                        } else if (bits == 1 || bits == 2 || bits == 4) {
                            size_t per_byte = 8u / (size_t)bits;
                            size_t pos = i / per_byte;
                            size_t shift = 8u - (size_t)bits *
                                                    (i % per_byte + 1u);
                            if (pos < payload_size) {
                                index = (((const uint8_t *)copy)[pos] >> shift) &
                                        ((1u << bits) - 1u);
                            }
                        }
                        if ((index + 1u) * (size_t)base_components <=
                            palette_size) {
                            const uint8_t *entry =
                                palette + index * base_components;
                            if (base_components == 1) {
                                rgb[i * 3u] = entry[0];
                                rgb[i * 3u + 1u] = entry[0];
                                rgb[i * 3u + 2u] = entry[0];
                            } else if (base_components == 3) {
                                rgb[i * 3u] = entry[0];
                                rgb[i * 3u + 1u] = entry[1];
                                rgb[i * 3u + 2u] = entry[2];
                            } else {
                                double k = (double)entry[3] / 255.0;
                                rgb[i * 3u] = (uint8_t)(
                                    (1.0 - (double)entry[0] / 255.0) *
                                    (1.0 - k) * 255.0);
                                rgb[i * 3u + 1u] = (uint8_t)(
                                    (1.0 - (double)entry[1] / 255.0) *
                                    (1.0 - k) * 255.0);
                                rgb[i * 3u + 2u] = (uint8_t)(
                                    (1.0 - (double)entry[2] / 255.0) *
                                    (1.0 - k) * 255.0);
                            }
                        }
                    }
                    free(copy);
                    copy = rgb;
                    payload_size = count * 3u;
                    out->color_components = 3;
                    out->bits_per_component = 8;
                    free((void *)out->media_type);
                    out->media_type = qw_pdf_view_strdup(
                        "application/octet-stream");
                    out->is_encoded = 0;
                }
                if (palette_from_stream) {
                    qw_buffer_free(&palette_buffer);
                }
            }
        } else if (color_name != NULL && strcmp(color_name, "CalGray") == 0) {
            QwPdfObj *params = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 1u));
            if (params != NULL && params->kind == QW_PDF_DICT &&
                qw_pdf_dict_get(document, params, "Gamma") != NULL &&
                out->width > 0u && out->height > 0u &&
                out->bits_per_component == 8 && !out->is_encoded) {
                size_t pixels = (size_t)out->width * out->height;
                uint8_t *rgb = (uint8_t *)malloc(pixels * 3u);
                size_t i;
                if (rgb == NULL) {
                    free(copy);
                    return -1;
                }
                qw_pdf_calgray_convert(copy, rgb, pixels, document, params);
                free(copy);
                copy = rgb;
                payload_size = pixels * 3u;
                out->color_components = 3;
                free((void *)out->media_type);
                out->media_type = qw_pdf_view_strdup(
                    "application/octet-stream");
                out->is_encoded = 0;
            }
        } else if (color_name != NULL && strcmp(color_name, "CalRGB") == 0) {
            QwPdfObj *params = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 1u));
            if (params != NULL && params->kind == QW_PDF_DICT &&
                out->width > 0u && out->height > 0u &&
                out->bits_per_component == 8 && !out->is_encoded) {
                size_t count = (size_t)out->width * out->height;
                qw_pdf_calrgb_convert((uint8_t *)copy, count, document, params);
                out->color_components = 3;
            }
        } else if (color_name != NULL && strcmp(color_name, "Lab") == 0) {
            QwPdfObj *whitepoint = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 1u));
            QwPdfObj *range = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 2u));
            double white[3] = {0.9642, 1.0, 0.8249};
            double lab_range[4] = {-128.0, 127.0, -128.0, 127.0};
            if (whitepoint != NULL && whitepoint->kind == QW_PDF_ARRAY &&
                whitepoint->value.array.count == 3u) {
                white[0] = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, whitepoint, 0u),
                    white[0]);
                white[1] = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, whitepoint, 1u),
                    white[1]);
                white[2] = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, whitepoint, 2u),
                    white[2]);
            }
            if (range != NULL && range->kind == QW_PDF_ARRAY &&
                range->value.array.count == 4u) {
                size_t r;
                for (r = 0u; r < 4u; ++r) {
                    lab_range[r] = qw_pdf_obj_number(
                        document, qw_pdf_array_get(document, range, r),
                        lab_range[r]);
                }
            }
            if (out->width > 0u && out->height > 0u &&
                out->bits_per_component == 8) {
                size_t count = (size_t)out->width * out->height;
                uint8_t *rgb = (uint8_t *)malloc(count * 3u);
                size_t i;
                if (rgb == NULL) {
                    free(copy);
                    return -1;
                }
                for (i = 0u; i < count; ++i) {
                    double l = (double)copy[i * 3u] / 255.0 * 100.0;
                    double av = lab_range[0] +
                                (lab_range[1] - lab_range[0]) *
                                    ((double)copy[i * 3u + 1u] / 255.0);
                    double bv = lab_range[2] +
                                (lab_range[3] - lab_range[2]) *
                                    ((double)copy[i * 3u + 2u] / 255.0);
                    qw_pdf_lab_to_rgb(l, av, bv, white, rgb + i * 3u);
                }
                free(copy);
                copy = rgb;
                payload_size = count * 3u;
                out->color_components = 3;
                free((void *)out->media_type);
                out->media_type = qw_pdf_view_strdup(
                    "application/octet-stream");
                out->is_encoded = 0;
            }
        } else if (color_name != NULL &&
                   strcmp(color_name, "ICCBased") == 0) {
            QwPdfObj *profile = qw_pdf_resolve(
                document, qw_pdf_array_get(document, space_array, 1u));
            int components = (int)qw_pdf_obj_int(
                document, qw_pdf_stream_dict_get(document, profile, "N"), 0);
            size_t pixels = (size_t)out->width * out->height;
            int samples_fit =
                components > 0 && pixels > 0u &&
                (size_t)components <= SIZE_MAX / pixels &&
                pixels * (size_t)components <= payload_size;
            if (components == 1 || components == 3 || components == 4) {
                out->color_components = components;
            }
            if (samples_fit && components == 1 &&
                out->bits_per_component == 8 &&
                !out->is_encoded && profile != NULL &&
                profile->kind == QW_PDF_STREAM && copy != NULL) {
                QwBuffer gray_buffer;
                QwError gray_error;
                qw_error_clear(&gray_error);
                qw_buffer_init(&gray_buffer);
                if (qw_pdf_stream_decode(document, profile, &gray_buffer,
                                         &gray_error) == QW_STATUS_OK &&
                    qw_pdf_icc_convert_gray(
                        copy, (size_t)out->width * out->height,
                        gray_buffer.data, gray_buffer.size)) {
                    size_t pixels = (size_t)out->width * out->height;
                    uint8_t *rgb = (uint8_t *)malloc(pixels * 3u);
                    size_t i;
                    if (rgb == NULL) {
                        qw_buffer_free(&gray_buffer);
                        return -1;
                    }
                    for (i = 0u; i < pixels; ++i) {
                        uint8_t value = copy[i];
                        rgb[i * 3u] = value;
                        rgb[i * 3u + 1u] = value;
                        rgb[i * 3u + 2u] = value;
                    }
                    free(copy);
                    copy = rgb;
                    payload_size = pixels * 3u;
                    out->color_components = 3;
                    free((void *)out->media_type);
                    out->media_type = qw_pdf_view_strdup(
                        "application/octet-stream");
                    out->is_encoded = 0;
                }
                qw_buffer_free(&gray_buffer);
            }
            if (samples_fit && components == 4 &&
                out->bits_per_component == 8 &&
                !out->is_encoded && profile != NULL &&
                profile->kind == QW_PDF_STREAM && copy != NULL) {
                QwBuffer cmyk_buffer;
                QwError cmyk_error;
                qw_error_clear(&cmyk_error);
                qw_buffer_init(&cmyk_buffer);
                if (qw_pdf_stream_decode(document, profile, &cmyk_buffer,
                                         &cmyk_error) == QW_STATUS_OK &&
                    qw_pdf_icc_convert_cmyk(
                        copy, (size_t)out->width * out->height,
                        cmyk_buffer.data, cmyk_buffer.size)) {
                    payload_size = (size_t)out->width * out->height * 3u;
                    out->color_components = 3;
                    free((void *)out->media_type);
                    out->media_type = qw_pdf_view_strdup(
                        "application/octet-stream");
                    out->is_encoded = 0;
                }
                qw_buffer_free(&cmyk_buffer);
            }
            if (samples_fit && components == 3 &&
                out->bits_per_component == 8 &&
                !out->is_encoded && profile != NULL &&
                profile->kind == QW_PDF_STREAM && copy != NULL) {
                QwBuffer icc_buffer;
                QwError icc_error;
                qw_error_clear(&icc_error);
                qw_buffer_init(&icc_buffer);
                if (qw_pdf_stream_decode(document, profile, &icc_buffer,
                                         &icc_error) == QW_STATUS_OK) {
                    if (!qw_pdf_icc_convert_rgb_mab(
                            copy, (size_t)out->width * out->height,
                            icc_buffer.data, icc_buffer.size)) {
                        qw_pdf_icc_convert_rgb(copy, (size_t)out->width *
                                                         out->height,
                                               icc_buffer.data,
                                               icc_buffer.size);
                    }
                }
                qw_buffer_free(&icc_buffer);
            }
        } else {
            color_object = head;
            color_name = qw_pdf_obj_name(document, color_object);
            if (color_name != NULL) {
                if (strcmp(color_name, "DeviceGray") == 0 ||
                    strcmp(color_name, "CalGray") == 0) {
                    out->color_components = 1;
                } else if (strcmp(color_name, "DeviceRGB") == 0 ||
                           strcmp(color_name, "CalRGB") == 0) {
                    out->color_components = 3;
                } else if (strcmp(color_name, "DeviceCMYK") == 0) {
                    out->color_components = 4;
                }
            }
        }
    } else {
        color_name = qw_pdf_obj_name(document, color_object);
        if (color_name != NULL) {
            if (strcmp(color_name, "DeviceGray") == 0 ||
                strcmp(color_name, "CalGray") == 0) {
                out->color_components = 1;
            } else if (strcmp(color_name, "DeviceRGB") == 0 ||
                       strcmp(color_name, "CalRGB") == 0) {
                out->color_components = 3;
            } else if (strcmp(color_name, "DeviceCMYK") == 0) {
                out->color_components = 4;
            }
        }
    }
    out->data = copy;

    {
        QwPdfObj *mask = qw_pdf_resolve(
            document, qw_pdf_stream_dict_get(document, stream, "SMask"));
        if (mask != NULL && mask->kind == QW_PDF_STREAM) {
            QwBuffer mask_buffer;
            QwError mask_error;
            uint32_t mask_width = (uint32_t)qw_pdf_obj_int(
                document, qw_pdf_stream_dict_get(document, mask, "Width"), 0);
            uint32_t mask_height = (uint32_t)qw_pdf_obj_int(
                document, qw_pdf_stream_dict_get(document, mask, "Height"), 0);
            int mask_bits = (int)qw_pdf_obj_int(
                document, qw_pdf_stream_dict_get(document, mask,
                                                 "BitsPerComponent"), 8);
            qw_error_clear(&mask_error);
            qw_buffer_init(&mask_buffer);
            if (qw_pdf_stream_decode(document, mask, &mask_buffer,
                                     &mask_error) == QW_STATUS_OK &&
                mask_bits == 8 && mask_width > 0u && mask_height > 0u &&
                mask_buffer.size >= (size_t)mask_width * (size_t)mask_height) {
                uint8_t *mask_copy = (uint8_t *)malloc(
                    (size_t)mask_width * (size_t)mask_height);
                if (mask_copy != NULL) {
                    memcpy(mask_copy, mask_buffer.data,
                           (size_t)mask_width * (size_t)mask_height);
                    out->mask = mask_copy;
                    out->mask_size = (size_t)mask_width * (size_t)mask_height;
                    out->mask_width = mask_width;
                    out->mask_height = mask_height;
                }
            }
            qw_buffer_free(&mask_buffer);
        }
    }
    if (!out->is_encoded && out->width > 0u && out->height > 0u &&
        out->color_components > 0) {
        size_t pixels = (size_t)out->width * out->height;
        if (pixels == 0u ||
            (size_t)out->color_components > SIZE_MAX / pixels ||
            pixels * (size_t)out->color_components > payload_size) {
            free((void *)out->name);
            free((void *)out->media_type);
            free(copy);
            memset(out, 0, sizeof(*out));
            return 0;
        }
    }
    out->size = payload_size;
    {
        QwPdfObj *decode = qw_pdf_resolve(
            document, qw_pdf_stream_dict_get(document, stream, "Decode"));
        if (decode != NULL && decode->kind == QW_PDF_ARRAY &&
            (decode->value.array.count == 2u ||
             decode->value.array.count >= 6u)) {
            size_t count = decode->value.array.count == 2u ? 2u : 6u;
            size_t d;
            for (d = 0u; d < count; ++d) {
                out->decode[d] = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, decode, d), 0.0);
            }
            out->has_decode = 1;
        }
    }
    qw_pdf_view_oc_off(document,
                       qw_pdf_resolve(
                           document,
                           qw_pdf_stream_dict_get(document, stream, "OC")),
                       &out->visible);
    if (out->name == NULL || out->media_type == NULL) {
        free((void *)out->name);
        free((void *)out->media_type);
        free(copy);
        memset(out, 0, sizeof(*out));
        return -1;
    }
    return 1;
}

void qw_pdf_view_image_free(QwPdfViewImage *image) {
    if (image == NULL) {
        return;
    }
    free((void *)image->name);
    free((void *)image->media_type);
    free((void *)image->data);
    free((void *)image->mask);
    memset(image, 0, sizeof(*image));
}

QwStatus qw_pdf_view_page_images(QwPdfViewDoc *doc, size_t index,
                                 QwPdfViewPageImages *out_images) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *xobjects;
    QwPdfViewImage *items = NULL;
    size_t capacity = 0u;
    size_t count = 0u;
    size_t charged = 0u;
    size_t i;

    if (doc == NULL || out_images == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_images, 0, sizeof(*out_images));
    out_images->struct_size = sizeof(*out_images);
    resources = qw_pdf_resolve(doc->document, page->resources);
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    xobjects = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, resources,
                                              "XObject"));
    if (xobjects == NULL || xobjects->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        QwPdfDictEntry *entry = &xobjects->value.dict.entries[i];
        QwPdfObj *stream = qw_pdf_resolve(doc->document, entry->value);
        QwPdfViewImage image;
        size_t item_cost;
        int extracted;

        memset(&image, 0, sizeof(image));
        extracted = qw_pdf_view_image_from_stream(doc->document, entry->key,
                                                  stream, &image);
        if (extracted < 0) {
            qw_pdf_view_images_free_items(items, count);
            return QW_STATUS_ERR_DECODE;
        }
        if (extracted == 0) {
            continue;
        }
        item_cost = image.size + sizeof(QwPdfViewImage);
        if (image.name != NULL) item_cost += strlen(image.name) + 1u;
        if (image.media_type != NULL) item_cost += strlen(image.media_type) + 1u;
        if (!qw_pdf_view_budget_ok(doc, charged + item_cost)) {
            qw_pdf_view_image_free(&image);
            qw_pdf_view_images_free_items(items, count);
            return QW_STATUS_ERR_RESOURCE_LIMIT;
        }
        if (count == capacity) {
            size_t next = capacity == 0u ? 4u : capacity * 2u;
            QwPdfViewImage *grown =
                (QwPdfViewImage *)realloc(items, next * sizeof(*items));
            if (grown == NULL) {
                qw_pdf_view_image_free(&image);
                qw_pdf_view_images_free_items(items, count);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
            items = grown;
            capacity = next;
        }
        items[count++] = image;
        charged += item_cost;
    }
    out_images->items = items;
    out_images->count = count;
    out_images->reserved = charged;
    out_images->owner = doc;
    qw_pdf_view_budget_charge(doc, charged);
    return QW_STATUS_OK;
}

void qw_pdf_view_page_images_free(QwPdfViewPageImages *images) {
    if (images == NULL) {
        return;
    }
    qw_pdf_view_images_free_items(images->items, images->count);
    qw_pdf_view_budget_release(images->owner, images->reserved);
    memset(images, 0, sizeof(*images));
}

static void qw_pdf_view_fonts_free_items(QwPdfViewFont *items, size_t count) {
    size_t i;

    if (items == NULL) {
        return;
    }
    for (i = 0u; i < count; ++i) {
        free((void *)items[i].name);
        free((void *)items[i].subtype);
    }
    free(items);
}

static int qw_pdf_view_font_glyph_count(QwPdfDocument *document,
                                        QwPdfObj *font) {
    QwPdfObj *descendants =
        qw_pdf_resolve(document, qw_pdf_dict_get(document, font,
                                                 "DescendantFonts"));
    if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
        descendants->value.array.count > 0u) {
        QwPdfObj *descendant =
            qw_pdf_resolve(document, qw_pdf_array_get(document, descendants, 0u));
        QwPdfObj *widths =
            qw_pdf_resolve(document, qw_pdf_dict_get(document, descendant,
                                                     "W"));
        long long total = 0;
        size_t i;
        if (widths != NULL && widths->kind == QW_PDF_ARRAY) {
            for (i = 0u; i < widths->value.array.count; ++i) {
                QwPdfObj *entry = qw_pdf_resolve(
                    document, qw_pdf_array_get(document, widths, i));
                if (entry == NULL) {
                    continue;
                }
                if (entry->kind == QW_PDF_ARRAY) {
                    total += (long long)entry->value.array.count;
                } else if (entry->kind == QW_PDF_INT && i + 1u < widths->value.array.count) {
                    QwPdfObj *next = qw_pdf_resolve(
                        document, qw_pdf_array_get(document, widths, i + 1u));
                    if (next != NULL && next->kind == QW_PDF_INT) {
                        long long first = entry->value.integer;
                        long long last = next->value.integer;
                        if (last >= first) {
                            total += last - first + 1;
                        }
                        ++i;
                    }
                }
            }
        }
        if (total > 0) {
            return total > 65536 ? 65536 : (int)total;
        }
        return 0;
    }
    {
        long long first = qw_pdf_obj_int(
            document, qw_pdf_dict_get(document, font, "FirstChar"), -1);
        long long last = qw_pdf_obj_int(
            document, qw_pdf_dict_get(document, font, "LastChar"), -1);
        if (first >= 0 && last >= first) {
            return (int)(last - first + 1);
        }
    }
    return 0;
}

QwStatus qw_pdf_view_page_fonts(QwPdfViewDoc *doc, size_t index,
                                QwPdfViewPageFonts *out_fonts) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *fonts;
    QwPdfViewFont *items = NULL;
    size_t count = 0u;
    size_t charged = 0u;
    size_t i;

    if (doc == NULL || out_fonts == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_fonts, 0, sizeof(*out_fonts));
    out_fonts->struct_size = sizeof(*out_fonts);
    resources = qw_pdf_resolve(doc->document, page->resources);
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    fonts = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, resources, "Font"));
    if (fonts == NULL || fonts->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    if (fonts->value.dict.count > 0u) {
        items = (QwPdfViewFont *)calloc(fonts->value.dict.count,
                                        sizeof(QwPdfViewFont));
        if (items == NULL) {
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
    }
    for (i = 0u; i < fonts->value.dict.count; ++i) {
        QwPdfDictEntry *entry = &fonts->value.dict.entries[i];
        QwPdfObj *font = qw_pdf_resolve(doc->document, entry->value);
        QwPdfObj *subtype_object;
        QwPdfObj *descriptor;
        const char *base_name;
        const char *subtype_name;
        QwPdfViewFont *info;
        int embedded = 0;
        double ascent = 0.0;
        double descent = 0.0;
        size_t item_cost = sizeof(QwPdfViewFont);

        if (font == NULL || font->kind != QW_PDF_DICT) {
            continue;
        }
        base_name = qw_pdf_obj_name(
            doc->document, qw_pdf_dict_get(doc->document, font, "BaseFont"));
        subtype_object = qw_pdf_dict_get(doc->document, font, "Subtype");
        subtype_name = qw_pdf_obj_name(doc->document, subtype_object);
        descriptor = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, font,
                                           "FontDescriptor"));
        if (descriptor != NULL && descriptor->kind == QW_PDF_DICT) {
            embedded = qw_pdf_dict_get(doc->document, descriptor,
                                       "FontFile") != NULL ||
                       qw_pdf_dict_get(doc->document, descriptor,
                                       "FontFile2") != NULL ||
                       qw_pdf_dict_get(doc->document, descriptor,
                                       "FontFile3") != NULL;
            ascent = qw_pdf_obj_number(
                         doc->document,
                         qw_pdf_dict_get(doc->document, descriptor, "Ascent"),
                         0.0) /
                     1000.0;
            descent = qw_pdf_obj_number(
                          doc->document,
                          qw_pdf_dict_get(doc->document, descriptor,
                                          "Descent"),
                          0.0) /
                      1000.0;
        }
        if (base_name != NULL) item_cost += strlen(base_name) + 1u;
        if (subtype_name != NULL) item_cost += strlen(subtype_name) + 1u;
        if (!qw_pdf_view_budget_ok(doc, charged + item_cost)) {
            qw_pdf_view_fonts_free_items(items, count);
            return QW_STATUS_ERR_RESOURCE_LIMIT;
        }
        info = &items[count];
        info->name = qw_pdf_view_strdup(base_name);
        info->subtype = qw_pdf_view_strdup(subtype_name);
        info->embedded = embedded;
        info->glyph_count = qw_pdf_view_font_glyph_count(doc->document, font);
        info->ascent = ascent;
        info->descent = descent;
        if (descriptor != NULL && descriptor->kind == QW_PDF_DICT) {
            QwPdfObj *bbox =
                qw_pdf_resolve(doc->document, qw_pdf_dict_get(
                                                   doc->document, descriptor,
                                                   "FontBBox"));
            if (bbox != NULL && bbox->kind == QW_PDF_ARRAY &&
                bbox->value.array.count == 4u) {
                info->bbox.x0 =
                    qw_pdf_obj_number(doc->document,
                                      qw_pdf_array_get(doc->document, bbox, 0u),
                                      0.0);
                info->bbox.y0 =
                    qw_pdf_obj_number(doc->document,
                                      qw_pdf_array_get(doc->document, bbox, 1u),
                                      0.0);
                info->bbox.x1 =
                    qw_pdf_obj_number(doc->document,
                                      qw_pdf_array_get(doc->document, bbox, 2u),
                                      0.0);
                info->bbox.y1 =
                    qw_pdf_obj_number(doc->document,
                                      qw_pdf_array_get(doc->document, bbox, 3u),
                                      0.0);
            }
        }
        if ((base_name != NULL && info->name == NULL) ||
            (subtype_name != NULL && info->subtype == NULL)) {
            qw_pdf_view_fonts_free_items(items, count);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        charged += item_cost;
        ++count;
    }
    out_fonts->items = items;
    out_fonts->count = count;
    out_fonts->reserved = charged;
    out_fonts->owner = doc;
    qw_pdf_view_budget_charge(doc, charged);
    return QW_STATUS_OK;
}

void qw_pdf_view_page_fonts_free(QwPdfViewPageFonts *fonts) {
    if (fonts == NULL) {
        return;
    }
    qw_pdf_view_fonts_free_items(fonts->items, fonts->count);
    qw_pdf_view_budget_release(fonts->owner, fonts->reserved);
    memset(fonts, 0, sizeof(*fonts));
}

QwStatus qw_pdf_view_page_content(const QwPdfViewDoc *doc, size_t index,
                                  const uint8_t **out_bytes,
                                  size_t *out_size) {
    const QwPdfPage *page;

    if (doc == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (out_bytes != NULL) {
        *out_bytes = page->content.data;
    }
    if (out_size != NULL) {
        *out_size = page->content.size;
    }
    return QW_STATUS_OK;
}


static QwPdfObj *qw_pdf_view_scope_resources(QwPdfDocument *document,
                                             const QwPdfPage *page,
                                             const char *form_name) {
    QwPdfObj *resources = qw_pdf_resolve(document, page->resources);

    if (form_name != NULL && form_name[0] != '\0' && resources != NULL &&
        resources->kind == QW_PDF_DICT) {
        QwPdfObj *xobjects = qw_pdf_resolve(
            document, qw_pdf_dict_get(document, resources, "XObject"));
        size_t i;
        if (xobjects != NULL && xobjects->kind == QW_PDF_DICT) {
            for (i = 0u; i < xobjects->value.dict.count; ++i) {
                if (strcmp(xobjects->value.dict.entries[i].key, form_name) ==
                    0) {
                    QwPdfObj *stream = qw_pdf_resolve(
                        document, xobjects->value.dict.entries[i].value);
                    QwPdfObj *form_resources;
                    if (stream == NULL || stream->kind != QW_PDF_STREAM) {
                        break;
                    }
                    form_resources = qw_pdf_resolve(
                        document, qw_pdf_stream_dict_get(document, stream,
                                                         "Resources"));
                    if (form_resources != NULL &&
                        form_resources->kind == QW_PDF_DICT) {
                        return form_resources;
                    }
                    break;
                }
            }
        }
    }
    return resources;
}

static QwPdfObj *qw_pdf_view_font_in_resources(QwPdfDocument *document,
                                               QwPdfObj *resources,
                                               const char *font_name) {
    QwPdfObj *fonts;
    size_t i;

    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return NULL;
    }
    fonts = qw_pdf_resolve(document, qw_pdf_dict_get(document, resources,
                                                    "Font"));
    if (fonts == NULL || fonts->kind != QW_PDF_DICT || font_name == NULL) {
        return NULL;
    }
    for (i = 0u; i < fonts->value.dict.count; ++i) {
        if (strcmp(fonts->value.dict.entries[i].key, font_name) == 0) {
            return qw_pdf_resolve(document, fonts->value.dict.entries[i].value);
        }
    }
    return NULL;
}

static double qw_pdf_view_type0_width(QwPdfDocument *document, QwPdfObj *font,
                                      unsigned code) {
    QwPdfObj *descendants = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, font, "DescendantFonts"));
    QwPdfObj *descendant;
    QwPdfObj *widths;
    double default_width = 1000.0;
    size_t i;

    if (descendants == NULL || descendants->kind != QW_PDF_ARRAY ||
        descendants->value.array.count == 0u) {
        return 500.0;
    }
    descendant = qw_pdf_resolve(
        document, qw_pdf_array_get(document, descendants, 0u));
    if (descendant == NULL) {
        return 500.0;
    }
    default_width = qw_pdf_obj_number(
        document, qw_pdf_dict_get(document, descendant, "DW"), 1000.0);
    widths = qw_pdf_resolve(document, qw_pdf_dict_get(document, descendant,
                                                     "W"));
    if (widths == NULL || widths->kind != QW_PDF_ARRAY) {
        return default_width;
    }
    for (i = 0u; i < widths->value.array.count; ++i) {
        long long first = qw_pdf_obj_int(
            document, qw_pdf_array_get(document, widths, i), -1);
        QwPdfObj *next;
        if (first < 0) {
            continue;
        }
        next = qw_pdf_resolve(document,
                              qw_pdf_array_get(document, widths, i + 1u));
        if (next == NULL) {
            continue;
        }
        if (next->kind == QW_PDF_ARRAY) {
            size_t count = next->value.array.count;
            if ((unsigned long long)code >= (unsigned long long)first &&
                (unsigned long long)code < (unsigned long long)first + count) {
                return qw_pdf_obj_number(
                    document,
                    qw_pdf_array_get(document, next,
                                     (size_t)(code - (unsigned)first)),
                    default_width);
            }
        } else if (next->kind == QW_PDF_INT) {
            long long last = next->value.integer;
            if ((long long)code >= first && (long long)code <= last) {
                return qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, widths, i + 2u),
                    default_width);
            }
            i += 1u;
        }
    }
    return default_width;
}

static double qw_pdf_view_simple_width(QwPdfDocument *document,
                                       QwPdfObj *font, unsigned code) {
    QwPdfObj *widths = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, font, "Widths"));
    long long first = qw_pdf_obj_int(
        document, qw_pdf_dict_get(document, font, "FirstChar"), 0);
    QwPdfObj *descriptor = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, font, "FontDescriptor"));
    double missing = 500.0;

    if (descriptor != NULL && descriptor->kind == QW_PDF_DICT) {
        missing = qw_pdf_obj_number(
            document, qw_pdf_dict_get(document, descriptor, "MissingWidth"),
            500.0);
    }
    if (widths != NULL && widths->kind == QW_PDF_ARRAY && first >= 0) {
        size_t index = (size_t)code - (size_t)first;
        if (index < widths->value.array.count) {
            return qw_pdf_obj_number(
                document, qw_pdf_array_get(document, widths, index), missing);
        }
    }
    return missing;
}

QwStatus qw_pdf_view_text_width(const QwPdfViewDoc *doc, size_t index,
                                const char *font_name, double font_size,
                                const uint8_t *bytes, size_t length,
                                double *out_width) {
    const QwPdfPage *page;
    QwPdfObj *font;
    const char *subtype;
    int type0;
    double total = 0.0;
    size_t i;

    if (doc == NULL || doc->document == NULL || bytes == NULL ||
        out_width == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    {
        QwPdfObj *resources =
            qw_pdf_view_scope_resources(doc->document, page, NULL);
        font = qw_pdf_view_font_in_resources(doc->document, resources,
                                             font_name);
    }
    if (font == NULL || font->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    subtype = qw_pdf_obj_name(
        doc->document, qw_pdf_dict_get(doc->document, font, "Subtype"));
    type0 = subtype != NULL && strcmp(subtype, "Type0") == 0;
    if (type0) {
        for (i = 0u; i + 1u < length; i += 2u) {
            unsigned code = ((unsigned)bytes[i] << 8) | (unsigned)bytes[i + 1u];
            total += qw_pdf_view_type0_width(doc->document, font, code);
        }
    } else {
        for (i = 0u; i < length; ++i) {
            total += qw_pdf_view_simple_width(doc->document, font, bytes[i]);
        }
    }
    if (font_size > 0.0) {
        total = total / 1000.0 * font_size;
    }
    *out_width = total;
    return QW_STATUS_OK;
}


static int qw_pdf_view_form_count(QwPdfDocument *document, QwPdfObj *xobjects) {
    size_t i;
    int count = 0;
    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        QwPdfObj *stream = qw_pdf_resolve(document,
                                          xobjects->value.dict.entries[i].value);
        const char *subtype;
        if (stream == NULL || stream->kind != QW_PDF_STREAM) {
            continue;
        }
        subtype = qw_pdf_obj_name(
            document, qw_pdf_stream_dict_get(document, stream, "Subtype"));
        if (subtype != NULL && strcmp(subtype, "Form") == 0) {
            ++count;
        }
    }
    return count;
}

QwStatus qw_pdf_view_page_forms(const QwPdfViewDoc *doc, size_t index,
                                QwPdfViewPageForms *out_forms) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *xobjects;
    QwPdfViewForm *items = NULL;
    size_t count = 0u;
    size_t i;

    if (doc == NULL || out_forms == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_forms, 0, sizeof(*out_forms));
    out_forms->struct_size = sizeof(*out_forms);
    resources = qw_pdf_resolve(doc->document, page->resources);
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    xobjects = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, resources,
                                              "XObject"));
    if (xobjects == NULL || xobjects->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    {
        int total = qw_pdf_view_form_count(doc->document, xobjects);
        if (total <= 0) {
            return QW_STATUS_OK;
        }
        items = (QwPdfViewForm *)calloc((size_t)total, sizeof(QwPdfViewForm));
        if (items == NULL) {
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
    }
    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        QwPdfDictEntry *entry = &xobjects->value.dict.entries[i];
        QwPdfObj *stream = qw_pdf_resolve(doc->document, entry->value);
        const char *subtype;
        QwPdfObj *matrix;
        QwPdfObj *bbox;
        QwBuffer buffer;
        QwError error;
        uint8_t *copy;

        if (stream == NULL || stream->kind != QW_PDF_STREAM) {
            continue;
        }
        subtype = qw_pdf_obj_name(
            doc->document, qw_pdf_stream_dict_get(doc->document, stream,
                                                  "Subtype"));
        if (subtype == NULL || strcmp(subtype, "Form") != 0) {
            continue;
        }
        qw_error_clear(&error);
        qw_buffer_init(&buffer);
        if (qw_pdf_stream_decode(doc->document, stream, &buffer, &error) !=
            QW_STATUS_OK) {
            qw_buffer_free(&buffer);
            continue;
        }
        copy = (uint8_t *)qw_arena_alloc(doc->arena,
                                         buffer.size == 0u ? 1u : buffer.size,
                                         1);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
            qw_pdf_view_page_forms_free(out_forms);
            free(items);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (buffer.size > 0u) {
            memcpy(copy, buffer.data, buffer.size);
        }
        items[count].name = qw_pdf_view_strdup(entry->key);
        qw_pdf_view_oc_off(
            doc->document,
            qw_pdf_resolve(doc->document,
                           qw_pdf_stream_dict_get(doc->document, stream,
                                                  "OC")),
            &items[count].visible);
        items[count].content = copy;
        items[count].content_size = buffer.size;
        qw_buffer_free(&buffer);
        items[count].matrix = (QwPdfViewMatrix){1.0, 0.0, 0.0, 1.0, 0.0, 0.0};
        matrix = qw_pdf_resolve(
            doc->document, qw_pdf_stream_dict_get(doc->document, stream,
                                                  "Matrix"));
        if (matrix != NULL && matrix->kind == QW_PDF_ARRAY &&
            matrix->value.array.count == 6u) {
            items[count].has_matrix = 1;
            items[count].matrix.a = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 0u), 1.0);
            items[count].matrix.b = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 1u), 0.0);
            items[count].matrix.c = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 2u), 0.0);
            items[count].matrix.d = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 3u), 1.0);
            items[count].matrix.e = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 4u), 0.0);
            items[count].matrix.f = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, matrix, 5u), 0.0);
        }
        {
            QwPdfObj *group = qw_pdf_resolve(
                doc->document,
                qw_pdf_stream_dict_get(doc->document, stream, "Group"));
            if (group != NULL && group->kind == QW_PDF_DICT) {
                const char *group_subtype = qw_pdf_obj_name(
                    doc->document,
                    qw_pdf_dict_get(doc->document, group, "S"));
                if (group_subtype != NULL &&
                    strcmp(group_subtype, "Transparency") == 0) {
                    items[count].has_group = 1;
                    {
                        QwPdfObj *flag = qw_pdf_resolve(
                            doc->document,
                            qw_pdf_dict_get(doc->document, group, "I"));
                        items[count].group_isolated =
                            flag != NULL && flag->kind == QW_PDF_BOOL &&
                                    flag->value.boolean
                                ? 1
                                : 0;
                        flag = qw_pdf_resolve(
                            doc->document,
                            qw_pdf_dict_get(doc->document, group, "K"));
                        items[count].group_knockout =
                            flag != NULL && flag->kind == QW_PDF_BOOL &&
                                    flag->value.boolean
                                ? 1
                                : 0;
                    }
                }
            }
        }
        bbox = qw_pdf_resolve(doc->document,
                              qw_pdf_stream_dict_get(doc->document, stream,
                                                     "BBox"));
        if (bbox != NULL && bbox->kind == QW_PDF_ARRAY &&
            bbox->value.array.count == 4u) {
            items[count].bbox.x0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, bbox, 0u), 0.0);
            items[count].bbox.y0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, bbox, 1u), 0.0);
            items[count].bbox.x1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, bbox, 2u), 0.0);
            items[count].bbox.y1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, bbox, 3u), 0.0);
        }
        if (items[count].name == NULL) {
            qw_pdf_view_page_forms_free(out_forms);
            free(items);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        ++count;
    }
    out_forms->items = items;
    out_forms->count = count;
    out_forms->owner = (QwPdfViewDoc *)doc;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_forms_free(QwPdfViewPageForms *forms) {
    size_t i;

    if (forms == NULL) {
        return;
    }
    for (i = 0u; i < forms->count; ++i) {
        free((void *)forms->items[i].name);
    }
    free(forms->items);
    memset(forms, 0, sizeof(*forms));
}


static QwPdfObj *qw_pdf_view_annotation_appearance(QwPdfDocument *document,
                                                   QwPdfObj *annotation) {
    QwPdfObj *ap = qw_pdf_resolve(
        document, qw_pdf_dict_get(document, annotation, "AP"));
    QwPdfObj *normal;
    if (ap == NULL || ap->kind != QW_PDF_DICT) {
        return NULL;
    }
    normal = qw_pdf_resolve(document, qw_pdf_dict_get(document, ap, "N"));
    if (normal == NULL) {
        return NULL;
    }
    if (normal->kind == QW_PDF_STREAM) {
        return normal;
    }
    if (normal->kind == QW_PDF_DICT) {
        const char *state = qw_pdf_obj_name(
            document, qw_pdf_dict_get(document, annotation, "AS"));
        if (state != NULL) {
            size_t i;
            for (i = 0u; i < normal->value.dict.count; ++i) {
                if (strcmp(normal->value.dict.entries[i].key, state) == 0) {
                    return qw_pdf_resolve(
                        document, normal->value.dict.entries[i].value);
                }
            }
        }
        if (normal->value.dict.count > 0u) {
            return qw_pdf_resolve(
                document, normal->value.dict.entries[0].value);
        }
    }
    return NULL;
}


QwStatus qw_pdf_view_page_char_quads(const QwPdfViewDoc *doc,
                                     size_t page_index,
                                     QwPdfViewCharQuad **out_quads,
                                     size_t *out_count) {
    QwPdfViewPageText text;
    QwPdfViewCharQuad *quads = NULL;
    size_t count = 0u;
    size_t capacity = 0u;
    size_t i;
    QwStatus status;

    if (doc == NULL || out_quads == NULL || out_count == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_quads = NULL;
    *out_count = 0u;
    memset(&text, 0, sizeof(text));
    status = qw_pdf_view_page_text((QwPdfViewDoc *)doc, page_index, &text);
    if (status != QW_STATUS_OK) {
        return status;
    }
    for (i = 0u; i < text.run_count; ++i) {
        const QwPdfViewRun *run = &text.runs[i];
        const uint8_t *bytes = (const uint8_t *)run->text;
        size_t length = run->text != NULL ? strlen(run->text) : 0u;
        double pen_x;
        double pen_y;
        size_t pos = 0u;
        if (run->text == NULL || run->is_image || run->font_name == NULL ||
            run->font_size <= 0.0) {
            continue;
        }
        pen_x = run->origin_x != 0.0 || run->origin_y != 0.0
                    ? run->origin_x
                    : run->bbox.x0;
        pen_y = run->origin_y;
        while (pos < length) {
            size_t next = pos + 1u;
            double advance = 0.0;
            uint32_t code = 0u;
            if ((bytes[pos] & 0x80u) == 0u) {
                code = bytes[pos];
                next = pos + 1u;
            } else if ((bytes[pos] & 0xE0u) == 0xC0u && pos + 1u < length) {
                code = ((uint32_t)(bytes[pos] & 0x1Fu) << 6) |
                       (bytes[pos + 1u] & 0x3Fu);
                next = pos + 2u;
            } else if ((bytes[pos] & 0xF0u) == 0xE0u && pos + 2u < length) {
                code = ((uint32_t)(bytes[pos] & 0x0Fu) << 12) |
                       ((uint32_t)(bytes[pos + 1u] & 0x3Fu) << 6) |
                       (bytes[pos + 2u] & 0x3Fu);
                next = pos + 3u;
            } else {
                code = bytes[pos];
                next = pos + 1u;
            }
            if (qw_pdf_view_text_width(doc, page_index, run->font_name,
                                       run->font_size, bytes + pos,
                                       next - pos, &advance) != QW_STATUS_OK ||
                advance <= 0.0) {
                advance = run->bbox.x1 - run->bbox.x0;
            }
            if (capacity == count) {
                size_t grown = capacity == 0u ? 32u : capacity * 2u;
                QwPdfViewCharQuad *next_quads =
                    (QwPdfViewCharQuad *)realloc(quads,
                                                 grown * sizeof(*quads));
                if (next_quads == NULL) {
                    free(quads);
                    qw_pdf_view_page_text_free(&text);
                    return QW_STATUS_ERR_OUT_OF_MEMORY;
                }
                quads = next_quads;
                capacity = grown;
            }
            {
                double dir_x = run->tm_a;
                double dir_y = run->tm_b;
                double up_x = run->tm_c;
                double up_y = run->tm_d;
                double dir_len = sqrt(dir_x * dir_x + dir_y * dir_y);
                double up_len = sqrt(up_x * up_x + up_y * up_y);
                double height = run->font_size * 0.8;

                if (dir_len <= 0.0) {
                    dir_x = 1.0;
                    dir_y = 0.0;
                    dir_len = 1.0;
                }
                if (up_len <= 0.0) {
                    up_x = 0.0;
                    up_y = 1.0;
                    up_len = 1.0;
                }
                dir_x /= dir_len;
                dir_y /= dir_len;
                up_x /= up_len;
                up_y /= up_len;
                quads[count].corners[0].x = pen_x;
                quads[count].corners[0].y = pen_y;
                quads[count].corners[1].x = pen_x + dir_x * advance;
                quads[count].corners[1].y = pen_y + dir_y * advance;
                quads[count].corners[2].x =
                    quads[count].corners[1].x + up_x * height;
                quads[count].corners[2].y =
                    quads[count].corners[1].y + up_y * height;
                quads[count].corners[3].x =
                    quads[count].corners[0].x + up_x * height;
                quads[count].corners[3].y =
                    quads[count].corners[0].y + up_y * height;
            }
            {
                int c;
                quads[count].bbox.x0 = quads[count].corners[0].x;
                quads[count].bbox.x1 = quads[count].corners[0].x;
                quads[count].bbox.y0 = quads[count].corners[0].y;
                quads[count].bbox.y1 = quads[count].corners[0].y;
                for (c = 0; c < 4; ++c) {
                    if (quads[count].corners[c].x < quads[count].bbox.x0)
                        quads[count].bbox.x0 = quads[count].corners[c].x;
                    if (quads[count].corners[c].x > quads[count].bbox.x1)
                        quads[count].bbox.x1 = quads[count].corners[c].x;
                    if (quads[count].corners[c].y < quads[count].bbox.y0)
                        quads[count].bbox.y0 = quads[count].corners[c].y;
                    if (quads[count].corners[c].y > quads[count].bbox.y1)
                        quads[count].bbox.y1 = quads[count].corners[c].y;
                }
            }
            quads[count].line_id = run->line_id;
            quads[count].code = code;
            {
                double step_x = run->tm_a;
                double step_y = run->tm_b;
                double step_len = sqrt(step_x * step_x + step_y * step_y);
                if (step_len <= 0.0) {
                    step_x = 1.0;
                    step_y = 0.0;
                    step_len = 1.0;
                }
                pen_x += step_x / step_len * advance;
                pen_y += step_y / step_len * advance;
            }
            ++count;
            pos = next;
        }
    }
    if (count == 0u) {
        /* Fallback: visually placed text-layer runs carry no source codes. */
        for (i = 0u; i < text.run_count; ++i) {
            if (text.runs[i].text != NULL) {
                continue;
            }
            if (capacity == count) {
                size_t grown = capacity == 0u ? 8u : capacity * 2u;
                QwPdfViewCharQuad *next_quads =
                    (QwPdfViewCharQuad *)realloc(quads,
                                                 grown * sizeof(*quads));
                if (next_quads == NULL) {
                    free(quads);
                    qw_pdf_view_page_text_free(&text);
                    return QW_STATUS_ERR_OUT_OF_MEMORY;
                }
                quads = next_quads;
                capacity = grown;
            }
            quads[count].bbox = text.runs[i].bbox;
            quads[count].line_id = text.runs[i].line_id;
            quads[count].code = 0u;
            ++count;
        }
    }
    *out_quads = quads;
    *out_count = count;
    qw_pdf_view_page_text_free(&text);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_page_annotations(const QwPdfViewDoc *doc, size_t index,
                                      QwPdfViewPageAnnotations *out_annotations) {
    const QwPdfPage *page;
    QwPdfObj *annots;
    QwPdfViewAnnotation *items = NULL;
    size_t count = 0u;
    size_t i;

    if (doc == NULL || out_annotations == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_annotations, 0, sizeof(*out_annotations));
    out_annotations->struct_size = sizeof(*out_annotations);
    annots = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, page->dict,
                                            "Annots"));
    if (annots == NULL || annots->kind != QW_PDF_ARRAY ||
        annots->value.array.count == 0u) {
        return QW_STATUS_OK;
    }
    items = (QwPdfViewAnnotation *)calloc(annots->value.array.count,
                                          sizeof(QwPdfViewAnnotation));
    if (items == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    for (i = 0u; i < annots->value.array.count; ++i) {
        QwPdfObj *annotation = qw_pdf_resolve(
            doc->document, qw_pdf_array_get(doc->document, annots, i));
        QwPdfObj *rect;
        QwPdfObj *appearance;
        QwPdfViewAnnotation *item = &items[count];

        if (annotation == NULL || annotation->kind != QW_PDF_DICT) {
            continue;
        }
        memset(item, 0, sizeof(*item));
        qw_pdf_view_oc_off(
            doc->document,
            qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, annotation, "OC")),
            &item->visible);
        item->subtype = qw_pdf_view_strdup(qw_pdf_obj_name(
            doc->document, qw_pdf_dict_get(doc->document, annotation,
                                           "Subtype")));
        rect = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, annotation,
                                              "Rect"));
        if (rect != NULL && rect->kind == QW_PDF_ARRAY &&
            rect->value.array.count == 4u) {
            item->rect.x0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 0u), 0.0);
            item->rect.y0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 1u), 0.0);
            item->rect.x1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 2u), 0.0);
            item->rect.y1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 3u), 0.0);
        }
        appearance = qw_pdf_view_annotation_appearance(doc->document,
                                                       annotation);
        if (appearance != NULL && appearance->kind == QW_PDF_STREAM) {
            QwBuffer buffer;
            QwError error;
            uint8_t *copy;
            QwPdfObj *bbox;
            QwPdfObj *matrix;

            qw_error_clear(&error);
            qw_buffer_init(&buffer);
            if (qw_pdf_stream_decode(doc->document, appearance, &buffer,
                                     &error) == QW_STATUS_OK) {
                copy = (uint8_t *)qw_arena_alloc(
                    doc->arena, buffer.size == 0u ? 1u : buffer.size, 1);
                if (copy == NULL) {
                    qw_buffer_free(&buffer);
                    qw_pdf_view_page_annotations_free(out_annotations);
                    free(items);
                    return QW_STATUS_ERR_OUT_OF_MEMORY;
                }
                if (buffer.size > 0u) {
                    memcpy(copy, buffer.data, buffer.size);
                }
                item->has_appearance = 1;
                item->appearance = copy;
                item->appearance_size = buffer.size;
                bbox = qw_pdf_resolve(
                    doc->document, qw_pdf_stream_dict_get(
                                       doc->document, appearance, "BBox"));
                if (bbox != NULL && bbox->kind == QW_PDF_ARRAY &&
                    bbox->value.array.count == 4u) {
                    item->appearance_bbox.x0 = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, bbox, 0u), 0.0);
                    item->appearance_bbox.y0 = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, bbox, 1u), 0.0);
                    item->appearance_bbox.x1 = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, bbox, 2u), 0.0);
                    item->appearance_bbox.y1 = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, bbox, 3u), 0.0);
                }
                matrix = qw_pdf_resolve(
                    doc->document, qw_pdf_stream_dict_get(
                                       doc->document, appearance, "Matrix"));
                if (matrix != NULL && matrix->kind == QW_PDF_ARRAY &&
                    matrix->value.array.count == 6u) {
                    item->has_matrix = 1;
                    item->matrix.a = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 0u), 1.0);
                    item->matrix.b = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 1u), 0.0);
                    item->matrix.c = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 2u), 0.0);
                    item->matrix.d = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 3u), 1.0);
                    item->matrix.e = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 4u), 0.0);
                    item->matrix.f = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, 5u), 0.0);
                }
            }
            qw_buffer_free(&buffer);
        }
        ++count;
    }
    out_annotations->items = items;
    out_annotations->count = count;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_annotations_free(
    QwPdfViewPageAnnotations *annotations) {
    size_t i;

    if (annotations == NULL) {
        return;
    }
    for (i = 0u; i < annotations->count; ++i) {
        free((void *)annotations->items[i].subtype);
    }
    free(annotations->items);
    memset(annotations, 0, sizeof(*annotations));
}


struct QwPdfViewScope {
    QwPdfViewDoc *doc;
    QwPdfObj *resources;
    const QwPdfViewScope *parent;
    size_t depth;
};

static QwStatus qw_pdf_view_scope_alloc(QwPdfViewDoc *doc,
                                        const QwPdfViewScope *parent,
                                        QwPdfObj *resources,
                                        QwPdfViewScope **out_scope) {
    QwPdfViewScope *scope;

    if (doc == NULL || out_scope == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_scope = NULL;
    if (parent != NULL && parent->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (parent != NULL && parent->depth >= 32u) {
        return QW_STATUS_ERR_RESOURCE_LIMIT;
    }
    scope = (QwPdfViewScope *)calloc(1u, sizeof(*scope));
    if (scope == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    scope->doc = doc;
    scope->resources = resources;
    scope->parent = parent;
    scope->depth = parent != NULL ? parent->depth + 1u : 0u;
    *out_scope = scope;
    return QW_STATUS_OK;
}

static QwPdfObj *qw_pdf_view_scope_dict(QwPdfDocument *document,
                                        const QwPdfPage *page,
                                        const QwPdfViewScope *scope) {
    (void)document;
    (void)page;
    return scope != NULL ? scope->resources : NULL;
}

QwStatus qw_pdf_view_scope_page(const QwPdfViewDoc *doc, size_t index,
                                QwPdfViewScope **out_scope) {
    const QwPdfPage *page;

    if (doc == NULL || doc->document == NULL || out_scope == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    return qw_pdf_view_scope_alloc(
        (QwPdfViewDoc *)doc, NULL,
        qw_pdf_resolve(doc->document, page->resources), out_scope);
}

QwStatus qw_pdf_view_scope_form(const QwPdfViewDoc *doc, size_t index,
                                const QwPdfViewScope *parent,
                                const char *form_name,
                                QwPdfViewScope **out_scope) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *xobjects;
    size_t i;

    if (doc == NULL || doc->document == NULL || out_scope == NULL ||
        form_name == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    resources = qw_pdf_view_scope_dict(doc->document, page, parent);
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    xobjects = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, resources,
                                              "XObject"));
    if (xobjects == NULL || xobjects->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        QwPdfObj *stream;
        const char *subtype;
        QwPdfObj *form_resources;
        if (strcmp(xobjects->value.dict.entries[i].key, form_name) != 0) {
            continue;
        }
        stream = qw_pdf_resolve(doc->document,
                                xobjects->value.dict.entries[i].value);
        if (stream == NULL || stream->kind != QW_PDF_STREAM) {
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        subtype = qw_pdf_obj_name(
            doc->document, qw_pdf_stream_dict_get(doc->document, stream,
                                                  "Subtype"));
        if (subtype == NULL || strcmp(subtype, "Form") != 0) {
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        form_resources = qw_pdf_resolve(
            doc->document, qw_pdf_stream_dict_get(doc->document, stream,
                                                  "Resources"));
        if (form_resources == NULL || form_resources->kind != QW_PDF_DICT) {
            form_resources = resources;
        }
        return qw_pdf_view_scope_alloc((QwPdfViewDoc *)doc, parent,
                                       form_resources, out_scope);
    }
    return QW_STATUS_ERR_UNSUPPORTED;
}

QwStatus qw_pdf_view_scope_annotation(const QwPdfViewDoc *doc, size_t index,
                                      const QwPdfViewScope *parent,
                                      size_t annotation_index,
                                      QwPdfViewScope **out_scope) {
    const QwPdfPage *page;
    QwPdfObj *annots;
    QwPdfObj *annotation;
    QwPdfObj *appearance;
    QwPdfObj *resources;
    QwPdfObj *parent_resources;

    if (doc == NULL || doc->document == NULL || out_scope == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    annots = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, page->dict,
                                            "Annots"));
    if (annots == NULL || annots->kind != QW_PDF_ARRAY ||
        annotation_index >= annots->value.array.count) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    annotation = qw_pdf_resolve(
        doc->document,
        qw_pdf_array_get(doc->document, annots, annotation_index));
    if (annotation == NULL || annotation->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    appearance = qw_pdf_view_annotation_appearance(doc->document, annotation);
    if (appearance == NULL || appearance->kind != QW_PDF_STREAM) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    parent_resources =
        qw_pdf_view_scope_dict(doc->document, page, parent);
    resources = qw_pdf_resolve(
        doc->document, qw_pdf_stream_dict_get(doc->document, appearance,
                                              "Resources"));
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        resources = parent_resources;
    }
    return qw_pdf_view_scope_alloc((QwPdfViewDoc *)doc, parent, resources,
                                   out_scope);
}

void qw_pdf_view_scope_free(QwPdfViewScope *scope) {
    free(scope);
}

QwStatus qw_pdf_view_text_width_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope,
    const char *font_name, double font_size, const uint8_t *bytes,
    size_t length, double *out_width) {
    QwPdfObj *font;
    const char *subtype;
    int type0;
    double total = 0.0;
    size_t i;

    if (doc == NULL || doc->document == NULL || bytes == NULL ||
        out_width == NULL || scope == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    font = qw_pdf_view_font_in_resources(doc->document, scope->resources,
                                         font_name);
    if (font == NULL || font->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    subtype = qw_pdf_obj_name(
        doc->document, qw_pdf_dict_get(doc->document, font, "Subtype"));
    type0 = subtype != NULL && strcmp(subtype, "Type0") == 0;
    if (type0) {
        for (i = 0u; i + 1u < length; i += 2u) {
            unsigned code = ((unsigned)bytes[i] << 8) | (unsigned)bytes[i + 1u];
            total += qw_pdf_view_type0_width(doc->document, font, code);
        }
    } else {
        for (i = 0u; i < length; ++i) {
            total += qw_pdf_view_simple_width(doc->document, font, bytes[i]);
        }
    }
    if (font_size > 0.0) {
        total = total / 1000.0 * font_size;
    }
    *out_width = total;
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_image_in_scope(const QwPdfViewDoc *doc,
                                    const QwPdfViewScope *scope,
                                    const char *image_name,
                                    QwPdfViewImage *out_image) {
    QwPdfObj *resources;
    QwPdfObj *xobjects;
    size_t i;

    if (doc == NULL || doc->document == NULL || image_name == NULL ||
        out_image == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope != NULL && scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    resources = scope != NULL ? scope->resources : NULL;
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    xobjects = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, resources,
                                              "XObject"));
    if (xobjects == NULL || xobjects->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        if (strcmp(xobjects->value.dict.entries[i].key, image_name) != 0) {
            continue;
        }
        {
            QwPdfObj *stream = qw_pdf_resolve(
                doc->document, xobjects->value.dict.entries[i].value);
            int extracted;
            memset(out_image, 0, sizeof(*out_image));
            extracted = qw_pdf_view_image_from_stream(doc->document,
                                                      image_name, stream,
                                                      out_image);
            if (extracted < 0) {
                return QW_STATUS_ERR_DECODE;
            }
            return extracted == 0 ? QW_STATUS_ERR_UNSUPPORTED : QW_STATUS_OK;
        }
    }
    return QW_STATUS_ERR_UNSUPPORTED;
}


static void qw_pdf_view_shading_colour(QwPdfDocument *document, QwPdfObj *array,
                                       const double fallback,
                                       double out_rgb[3]) {
    size_t count = 0u;
    size_t i;
    double components[4] = {fallback, fallback, fallback, 0.0};

    array = qw_pdf_resolve(document, array);
    if (array != NULL && array->kind == QW_PDF_ARRAY) {
        count = array->value.array.count;
        if (count > 4u) {
            count = 4u;
        }
        for (i = 0u; i < count; ++i) {
            components[i] = qw_pdf_obj_number(
                document, qw_pdf_array_get(document, array, i), fallback);
        }
    }
    if (count == 1u) {
        out_rgb[0] = components[0];
        out_rgb[1] = components[0];
        out_rgb[2] = components[0];
    } else if (count == 3u) {
        out_rgb[0] = components[0];
        out_rgb[1] = components[1];
        out_rgb[2] = components[2];
    } else if (count == 4u) {
        out_rgb[0] = (1.0 - components[0]) * (1.0 - components[3]);
        out_rgb[1] = (1.0 - components[1]) * (1.0 - components[3]);
        out_rgb[2] = (1.0 - components[2]) * (1.0 - components[3]);
    } else {
        out_rgb[0] = fallback;
        out_rgb[1] = fallback;
        out_rgb[2] = fallback;
    }
    for (i = 0u; i < 3u; ++i) {
        if (out_rgb[i] < 0.0) out_rgb[i] = 0.0;
        if (out_rgb[i] > 1.0) out_rgb[i] = 1.0;
    }
}


static int qw_pdf_view_shading_add_stop(QwPdfViewShading *shading, double t,
                                        const double rgb[3]) {
    if (shading->stop_count >= (int)QW_PDF_VIEW_MAX_STOPS) {
        return 0;
    }
    shading->stop_t[shading->stop_count] = t < 0.0 ? 0.0 : (t > 1.0 ? 1.0 : t);
    shading->stop_rgb[shading->stop_count][0] = rgb[0];
    shading->stop_rgb[shading->stop_count][1] = rgb[1];
    shading->stop_rgb[shading->stop_count][2] = rgb[2];
    ++shading->stop_count;
    return 1;
}

static int qw_pdf_view_shading_same(const double a[3], const double b[3]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2];
}

static int qw_pdf_view_shading_stitch(QwPdfDocument *document,
                                      QwPdfObj *function,
                                      QwPdfViewShading *shading) {
    QwPdfObj *functions;
    QwPdfObj *bounds;
    QwPdfObj *domain;
    double domain0 = 0.0;
    double domain1 = 1.0;
    size_t count;
    size_t i;
    double next_start[3];
    int have_next_start = 0;

    functions = qw_pdf_resolve(document,
                               qw_pdf_dict_get(document, function,
                                               "Functions"));
    bounds = qw_pdf_resolve(document,
                            qw_pdf_dict_get(document, function, "Bounds"));
    if (functions == NULL || functions->kind != QW_PDF_ARRAY ||
        functions->value.array.count == 0u) {
        return 0;
    }
    count = functions->value.array.count;
    if (bounds != NULL && bounds->kind == QW_PDF_ARRAY &&
        bounds->value.array.count + 1u != count) {
        return 0;
    }
    domain = qw_pdf_resolve(document,
                            qw_pdf_dict_get(document, function, "Domain"));
    if (domain != NULL && domain->kind == QW_PDF_ARRAY &&
        domain->value.array.count == 2u) {
        domain0 = qw_pdf_obj_number(
            document, qw_pdf_array_get(document, domain, 0u), 0.0);
        domain1 = qw_pdf_obj_number(
            document, qw_pdf_array_get(document, domain, 1u), 1.0);
    }
    if (!(domain1 > domain0)) {
        return 0;
    }
    for (i = 0u; i < count; ++i) {
        QwPdfObj *sub = qw_pdf_resolve(
            document, qw_pdf_array_get(document, functions, i));
        double start[3];
        double end[3];
        double boundary;
        double normalized;

        if (sub == NULL || sub->kind != QW_PDF_DICT ||
            (int)qw_pdf_obj_int(document,
                                qw_pdf_dict_get(document, sub,
                                                "FunctionType"), -1) != 2 ||
            qw_pdf_obj_number(document,
                              qw_pdf_dict_get(document, sub, "N"), 1.0) != 1.0) {
            return 0;
        }
        qw_pdf_view_shading_colour(
            document, qw_pdf_dict_get(document, sub, "C0"), 0.0, start);
        qw_pdf_view_shading_colour(
            document, qw_pdf_dict_get(document, sub, "C1"), 1.0, end);
        if (i == 0u && !qw_pdf_view_shading_add_stop(shading, 0.0, start)) {
            return 0;
        }
        boundary = bounds != NULL && i < bounds->value.array.count
                       ? qw_pdf_obj_number(
                             document,
                             qw_pdf_array_get(document, bounds, i), domain1)
                       : domain1;
        normalized = (boundary - domain0) / (domain1 - domain0);
        if (!qw_pdf_view_shading_add_stop(shading, normalized, end)) {
            return 0;
        }
        if (i + 1u < count) {
            QwPdfObj *next = qw_pdf_resolve(
                document, qw_pdf_array_get(document, functions, i + 1u));
            if (next != NULL && next->kind == QW_PDF_DICT) {
                qw_pdf_view_shading_colour(
                    document, qw_pdf_dict_get(document, next, "C0"), 0.0,
                    next_start);
                have_next_start = 1;
            }
        }
        if (have_next_start && !qw_pdf_view_shading_same(end, next_start)) {
            if (!qw_pdf_view_shading_add_stop(shading, normalized,
                                              next_start)) {
                return 0;
            }
        }
        have_next_start = 0;
    }
    return shading->stop_count >= 2;
}


static double qw_pdf_view_shading_sample_value(const uint8_t *data,
                                               size_t index, int bits) {
    if (bits == 8) {
        return (double)data[index] / 255.0;
    }
    if (bits == 16) {
        unsigned value = ((unsigned)data[index * 2u] << 8) |
                         (unsigned)data[index * 2u + 1u];
        return (double)value / 65535.0;
    }
    return 0.0;
}

static int qw_pdf_view_shading_sampled(QwPdfDocument *document,
                                       QwPdfObj *function,
                                       QwPdfViewShading *shading) {
    QwPdfObj *range;
    QwPdfObj *size;
    QwPdfObj *decode;
    QwPdfObj *domain;
    QwBuffer buffer;
    QwError error;
    int bits;
    size_t components;
    size_t count;
    size_t samples;
    size_t stride;
    size_t i;
    size_t bytes_per_sample;

    if (function->kind != QW_PDF_STREAM) {
        return 0;
    }
    range = qw_pdf_resolve(document,
                           qw_pdf_stream_dict_get(document, function,
                                                  "Range"));
    size = qw_pdf_resolve(document,
                          qw_pdf_stream_dict_get(document, function, "Size"));
    domain = qw_pdf_resolve(document,
                            qw_pdf_stream_dict_get(document, function,
                                                   "Domain"));
    if (range == NULL || range->kind != QW_PDF_ARRAY ||
        range->value.array.count == 0u || size == NULL ||
        size->kind != QW_PDF_ARRAY || size->value.array.count != 1u ||
        domain == NULL || domain->kind != QW_PDF_ARRAY ||
        domain->value.array.count != 2u) {
        return 0;
    }
    components = range->value.array.count / 2u;
    if (range->value.array.count % 2u != 0u ||
        (components != 1u && components != 3u && components != 4u)) {
        return 0;
    }
    bits = (int)qw_pdf_obj_int(
        document,
        qw_pdf_stream_dict_get(document, function, "BitsPerSample"), 8);
    if (bits != 8 && bits != 16) {
        return 0;
    }
    count = (size_t)qw_pdf_obj_int(
        document, qw_pdf_array_get(document, size, 0u), 0);
    if (count == 0u) {
        return 0;
    }
    bytes_per_sample = components * (size_t)bits / 8u;
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    if (qw_pdf_stream_decode(document, function, &buffer, &error) !=
        QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return 0;
    }
    samples = buffer.size / bytes_per_sample;
    if (samples == 0u) {
        qw_buffer_free(&buffer);
        return 0;
    }
    if (samples > count) {
        samples = count;
    }
    stride = (samples + (size_t)QW_PDF_VIEW_MAX_STOPS - 1u) /
             (size_t)QW_PDF_VIEW_MAX_STOPS;
    if (stride == 0u) {
        stride = 1u;
    }
    decode = qw_pdf_resolve(
        document,
        qw_pdf_stream_dict_get(document, function, "Decode"));
    for (i = 0u; i < samples; i += stride) {
        double t = samples > 1u ? (double)i / (double)(samples - 1u) : 0.0;
        double rgb[3];
        double comps[4];
        size_t c;

        for (c = 0u; c < components; ++c) {
            double raw = qw_pdf_view_shading_sample_value(
                buffer.data, i * components + c, bits);
            double low = 0.0;
            double high = 1.0;
            if (decode != NULL && decode->kind == QW_PDF_ARRAY &&
                decode->value.array.count >= 2u * components) {
                low = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, decode, 2u * c), 0.0);
                high = qw_pdf_obj_number(
                    document, qw_pdf_array_get(document, decode, 2u * c + 1u),
                    1.0);
            }
            comps[c] = low + raw * (high - low);
        }
        if (components == 1u) {
            rgb[0] = comps[0];
            rgb[1] = comps[0];
            rgb[2] = comps[0];
        } else if (components == 3u) {
            rgb[0] = comps[0];
            rgb[1] = comps[1];
            rgb[2] = comps[2];
        } else {
            rgb[0] = (1.0 - comps[0]) * (1.0 - comps[3]);
            rgb[1] = (1.0 - comps[1]) * (1.0 - comps[3]);
            rgb[2] = (1.0 - comps[2]) * (1.0 - comps[3]);
        }
        for (c = 0u; c < 3u; ++c) {
            if (rgb[c] < 0.0) rgb[c] = 0.0;
            if (rgb[c] > 1.0) rgb[c] = 1.0;
        }
        if (!qw_pdf_view_shading_add_stop(shading, t, rgb)) {
            qw_buffer_free(&buffer);
            return 0;
        }
    }
    qw_buffer_free(&buffer);
    return shading->stop_count >= 2;
}


static QwPdfObj *qw_pdf_view_scope_shading_dict(QwPdfDocument *document,
                                                QwPdfObj *resources,
                                                const char *name) {
    QwPdfObj *shadings;
    size_t i;

    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return NULL;
    }
    shadings = qw_pdf_resolve(document,
                              qw_pdf_dict_get(document, resources, "Shading"));
    if (shadings == NULL || shadings->kind != QW_PDF_DICT) {
        return NULL;
    }
    for (i = 0u; i < shadings->value.dict.count; ++i) {
        if (strcmp(shadings->value.dict.entries[i].key, name) == 0) {
            return qw_pdf_resolve(document,
                                  shadings->value.dict.entries[i].value);
        }
    }
    return NULL;
}

QwStatus qw_pdf_view_shading_in_scope(const QwPdfViewDoc *doc,
                                      const QwPdfViewScope *scope,
                                      const char *name,
                                      QwPdfViewShading *out_shading) {
    QwPdfObj *resources;
    QwPdfObj *shading;
    QwPdfObj *coords;
    QwPdfObj *extend;
    QwPdfObj *function;
    size_t i;

    if (doc == NULL || doc->document == NULL || scope == NULL ||
        name == NULL || out_shading == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    resources = scope->resources;
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    shading = qw_pdf_view_scope_shading_dict(doc->document, resources, name);
    if (shading == NULL ||
        (shading->kind != QW_PDF_DICT && shading->kind != QW_PDF_STREAM)) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    memset(out_shading, 0, sizeof(*out_shading));
    out_shading->type = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_dict_get(doc->document, shading, "ShadingType"),
        0);
    coords = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, shading, "Coords"));
    if (coords != NULL && coords->kind == QW_PDF_ARRAY) {
        size_t needed = out_shading->type == 3 ? 6u : 4u;
        if (coords->value.array.count >= needed) {
            for (i = 0u; i < needed; ++i) {
                out_shading->coords[i] = qw_pdf_obj_number(
                    doc->document, qw_pdf_array_get(doc->document, coords, i),
                    0.0);
            }
        }
    }
    extend = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, shading, "Extend"));
    if (extend != NULL && extend->kind == QW_PDF_ARRAY &&
        extend->value.array.count == 2u) {
        size_t e;
        for (e = 0u; e < 2u; ++e) {
            QwPdfObj *flag = qw_pdf_resolve(
                doc->document, qw_pdf_array_get(doc->document, extend, e));
            out_shading->extend[e] =
                flag != NULL && flag->kind == QW_PDF_BOOL &&
                flag->value.boolean != 0;
        }
    }
    function = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, shading,
                                              "Function"));
    if (function != NULL && (function->kind == QW_PDF_DICT ||
                             function->kind == QW_PDF_STREAM)) {
        QwPdfObj *function_dict =
            function->kind == QW_PDF_STREAM
                ? qw_pdf_stream_dict_get(doc->document, function,
                                         "FunctionType")
                : qw_pdf_dict_get(doc->document, function, "FunctionType");
        int function_type = (int)qw_pdf_obj_int(doc->document, function_dict, 0);
        if (function_type == 2) {
            out_shading->exponent = qw_pdf_obj_number(
                doc->document, qw_pdf_dict_get(doc->document, function, "N"),
                1.0);
            qw_pdf_view_shading_colour(
                doc->document,
                qw_pdf_dict_get(doc->document, function, "C0"), 0.0,
                out_shading->c0);
            qw_pdf_view_shading_colour(
                doc->document,
                qw_pdf_dict_get(doc->document, function, "C1"), 1.0,
                out_shading->c1);
            out_shading->has_ramp = 1;
            (void)qw_pdf_view_shading_add_stop(out_shading, 0.0,
                                               out_shading->c0);
            (void)qw_pdf_view_shading_add_stop(out_shading, 1.0,
                                               out_shading->c1);
        } else if (function_type == 0) {
            out_shading->has_ramp = qw_pdf_view_shading_sampled(
                doc->document, function, out_shading);
            if (out_shading->has_ramp) {
                memcpy(out_shading->c0, out_shading->stop_rgb[0],
                       sizeof(out_shading->c0));
                memcpy(out_shading->c1,
                       out_shading->stop_rgb[out_shading->stop_count - 1],
                       sizeof(out_shading->c1));
                out_shading->exponent = 1.0;
            }
        } else if (function_type == 3) {
            out_shading->has_ramp = qw_pdf_view_shading_stitch(
                doc->document, function, out_shading);
            if (out_shading->has_ramp) {
                memcpy(out_shading->c0, out_shading->stop_rgb[0],
                       sizeof(out_shading->c0));
                memcpy(out_shading->c1,
                       out_shading->stop_rgb[out_shading->stop_count - 1],
                       sizeof(out_shading->c1));
                out_shading->exponent = 1.0;
            }
        }
    }
    return QW_STATUS_OK;
}


static QwPdfObj *qw_pdf_view_scope_pattern_stream(QwPdfDocument *document,
                                                  QwPdfObj *resources,
                                                  const char *name) {
    QwPdfObj *patterns;
    size_t i;

    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return NULL;
    }
    patterns = qw_pdf_resolve(document,
                              qw_pdf_dict_get(document, resources, "Pattern"));
    if (patterns == NULL || patterns->kind != QW_PDF_DICT) {
        return NULL;
    }
    for (i = 0u; i < patterns->value.dict.count; ++i) {
        if (strcmp(patterns->value.dict.entries[i].key, name) == 0) {
            return qw_pdf_resolve(document,
                                  patterns->value.dict.entries[i].value);
        }
    }
    return NULL;
}

QwStatus qw_pdf_view_pattern_in_scope(const QwPdfViewDoc *doc,
                                      const QwPdfViewScope *scope,
                                      const char *name,
                                      QwPdfViewPattern *out_pattern) {
    QwPdfObj *pattern;
    QwPdfObj *bbox;
    QwPdfObj *matrix;
    QwBuffer buffer;
    QwError error;
    uint8_t *copy;
    size_t i;

    if (doc == NULL || doc->document == NULL || scope == NULL ||
        name == NULL || out_pattern == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    pattern = qw_pdf_view_scope_pattern_stream(doc->document,
                                               scope->resources, name);
    if (pattern == NULL || pattern->kind != QW_PDF_STREAM) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    memset(out_pattern, 0, sizeof(*out_pattern));
    out_pattern->type = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "PatternType"), 0);
    out_pattern->paint_type = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "PaintType"), 1);
    out_pattern->tiling_type = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "TilingType"), 1);
    out_pattern->xstep = qw_pdf_obj_number(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "XStep"), 0.0);
    out_pattern->ystep = qw_pdf_obj_number(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "YStep"), 0.0);
    bbox = qw_pdf_resolve(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "BBox"));
    if (bbox != NULL && bbox->kind == QW_PDF_ARRAY &&
        bbox->value.array.count == 4u) {
        for (i = 0u; i < 4u; ++i) {
            out_pattern->bbox[i] = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, bbox, i), 0.0);
        }
    }
    matrix = qw_pdf_resolve(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "Matrix"));
    if (matrix != NULL && matrix->kind == QW_PDF_ARRAY &&
        matrix->value.array.count == 6u) {
        out_pattern->has_matrix = 1;
        out_pattern->matrix.a = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 0u), 1.0);
        out_pattern->matrix.b = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 1u), 0.0);
        out_pattern->matrix.c = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 2u), 0.0);
        out_pattern->matrix.d = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 3u), 1.0);
        out_pattern->matrix.e = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 4u), 0.0);
        out_pattern->matrix.f = qw_pdf_obj_number(
            doc->document, qw_pdf_array_get(doc->document, matrix, 5u), 0.0);
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    if (qw_pdf_stream_decode(doc->document, pattern, &buffer, &error) !=
        QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return QW_STATUS_ERR_DECODE;
    }
    copy = (uint8_t *)qw_arena_alloc(doc->arena,
                                     buffer.size == 0u ? 1u : buffer.size, 1);
    if (copy == NULL) {
        qw_buffer_free(&buffer);
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    if (buffer.size > 0u) {
        memcpy(copy, buffer.data, buffer.size);
    }
    out_pattern->content = copy;
    out_pattern->content_size = buffer.size;
    qw_buffer_free(&buffer);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_scope_pattern(const QwPdfViewDoc *doc, size_t index,
                                   const QwPdfViewScope *parent,
                                   const char *name,
                                   QwPdfViewScope **out_scope) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *pattern;
    QwPdfObj *pattern_resources;

    if (doc == NULL || doc->document == NULL || out_scope == NULL ||
        name == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    resources = qw_pdf_view_scope_dict(doc->document, page, parent);
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    pattern = qw_pdf_view_scope_pattern_stream(doc->document, resources, name);
    if (pattern == NULL || pattern->kind != QW_PDF_STREAM) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    pattern_resources = qw_pdf_resolve(
        doc->document, qw_pdf_stream_dict_get(doc->document, pattern,
                                              "Resources"));
    if (pattern_resources == NULL ||
        pattern_resources->kind != QW_PDF_DICT) {
        pattern_resources = resources;
    }
    return qw_pdf_view_scope_alloc((QwPdfViewDoc *)doc, parent,
                                   pattern_resources, out_scope);
}


static int qw_pdf_view_inline_delimiter(uint8_t c) {
    return c == 0u || c == 9u || c == 10u || c == 12u || c == 13u || c == 32u ||
           c == '(' || c == ')' || c == '<' || c == '>' || c == '[' ||
           c == ']' || c == '{' || c == '}' || c == '/' || c == '%';
}

static size_t qw_pdf_view_inline_skip_ws(const uint8_t *data, size_t size,
                                         size_t pos) {
    while (pos < size &&
           (data[pos] == 9u || data[pos] == 10u || data[pos] == 12u ||
            data[pos] == 13u || data[pos] == 32u)) {
        ++pos;
    }
    return pos;
}

static int qw_pdf_view_inline_word(const uint8_t *data, size_t size,
                                   size_t *pos, char *out, size_t out_size) {
    size_t start = *pos;
    size_t length = 0u;
    while (*pos < size && !qw_pdf_view_inline_delimiter(data[*pos])) {
        if (length + 1u < out_size) {
            out[length++] = (char)data[*pos];
        }
        ++*pos;
    }
    out[length] = '\0';
    return length > 0u || *pos > start;
}

static int qw_pdf_view_inline_number(const char *text, double *out_value) {
    char *end = NULL;
    double value;
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    value = strtod(text, &end);
    if (end == text || (end != NULL && *end != '\0')) {
        return 0;
    }
    *out_value = value;
    return 1;
}

static int qw_pdf_view_inline_components(const char *cs) {
    if (cs == NULL) return 0;
    if (strcmp(cs, "G") == 0 || strcmp(cs, "DeviceGray") == 0 ||
        strcmp(cs, "CalGray") == 0) {
        return 1;
    }
    if (strcmp(cs, "RGB") == 0 || strcmp(cs, "DeviceRGB") == 0 ||
        strcmp(cs, "CalRGB") == 0) {
        return 3;
    }
    if (strcmp(cs, "CMYK") == 0 || strcmp(cs, "DeviceCMYK") == 0) {
        return 4;
    }
    return 0;
}

QwStatus qw_pdf_view_page_inline_images(const QwPdfViewDoc *doc, size_t index,
                                        QwPdfViewPageInlineImages *out_images) {
    const QwPdfPage *page;
    const uint8_t *data;
    size_t size;
    size_t pos = 0u;
    QwPdfViewInlineImage *items = NULL;
    size_t count = 0u;
    size_t capacity = 0u;

    if (doc == NULL || out_images == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_images, 0, sizeof(*out_images));
    out_images->struct_size = sizeof(*out_images);
    data = page->content.data;
    size = page->content.size;
    while (pos + 1u < size) {
        size_t bi = pos;
        if (!(data[bi] == 'B' && data[bi + 1u] == 'I') ||
            (bi > 0u && !qw_pdf_view_inline_delimiter(data[bi - 1u])) ||
            (bi + 2u < size && !qw_pdf_view_inline_delimiter(data[bi + 2u]))) {
            ++pos;
            continue;
        }
        {
            size_t cursor = bi + 2u;
            double width = 0.0;
            double height = 0.0;
            double bpc = 8.0;
            char cs[32] = {0};
            char filter[32] = {0};
            int ok = 1;
            size_t data_start = 0u;
            size_t payload_start = 0u;
            size_t payload_size = 0u;
            size_t end = 0u;

            while (cursor < size) {
                char key[64];
                cursor = qw_pdf_view_inline_skip_ws(data, size, cursor);
                if (cursor + 1u < size && data[cursor] == 'I' &&
                    data[cursor + 1u] == 'D' &&
                    (cursor + 2u >= size ||
                     qw_pdf_view_inline_delimiter(data[cursor + 2u]))) {
                    data_start = cursor + 2u;
                    if (data_start < size &&
                        (data[data_start] == 32u || data[data_start] == 10u ||
                         data[data_start] == 13u)) {
                        ++data_start;
                    }
                    break;
                }
                if (data[cursor] != '/') {
                    ++cursor;
                    continue;
                }
                ++cursor;
                if (!qw_pdf_view_inline_word(data, size, &cursor, key,
                                             sizeof(key))) {
                    ok = 0;
                    break;
                }
                cursor = qw_pdf_view_inline_skip_ws(data, size, cursor);
                if (cursor >= size) {
                    ok = 0;
                    break;
                }
                if (data[cursor] == '/') {
                    char value[32];
                    ++cursor;
                    if (!qw_pdf_view_inline_word(data, size, &cursor, value,
                                                 sizeof(value))) {
                        ok = 0;
                        break;
                    }
                    if (strcmp(key, "CS") == 0) {
                        memcpy(cs, value, sizeof(cs) - 1u);
                    } else if (strcmp(key, "F") == 0) {
                        memcpy(filter, value, sizeof(filter) - 1u);
                    }
                    continue;
                }
                if (data[cursor] == '[') {
                    size_t depth = 0u;
                    while (cursor < size &&
                           !(data[cursor] == ']' && depth == 1u)) {
                        if (data[cursor] == '[') ++depth;
                        if (data[cursor] == ']') --depth;
                        ++cursor;
                    }
                    ++cursor;
                    if (strcmp(key, "F") == 0) {
                        filter[0] = '\0';
                    }
                    continue;
                }
                {
                    char value[32];
                    if (!qw_pdf_view_inline_word(data, size, &cursor, value,
                                                 sizeof(value))) {
                        ok = 0;
                        break;
                    }
                    if (strcmp(key, "W") == 0) {
                        ok = qw_pdf_view_inline_number(value, &width);
                    } else if (strcmp(key, "H") == 0) {
                        ok = qw_pdf_view_inline_number(value, &height);
                    } else if (strcmp(key, "BPC") == 0) {
                        ok = qw_pdf_view_inline_number(value, &bpc);
                    }
                }
                if (!ok) break;
            }
            if (data_start == 0u) {
                ++pos;
                continue;
            }
            {
                int components = qw_pdf_view_inline_components(cs);
                int expected = (int)((double)components * width * height *
                                     bpc / 8.0);
                if (filter[0] != '\0' && strcmp(filter, "DCTDecode") != 0) {
                    /* Unsupported filter: skip to the next EI and move on. */
                    size_t scan = data_start;
                    while (scan + 1u < size &&
                           !(data[scan] == 'E' && data[scan + 1u] == 'I' &&
                             qw_pdf_view_inline_delimiter(data[scan - 1u]))) {
                        ++scan;
                    }
                    pos = scan + 2u;
                    continue;
                }
                if (filter[0] == '\0' && expected > 0 &&
                    data_start + (size_t)expected <= size) {
                    payload_start = data_start;
                    payload_size = (size_t)expected;
                    {
                        size_t scan = data_start + payload_size;
                        while (scan < size && qw_pdf_view_inline_delimiter(
                                                   data[scan]) &&
                               !(data[scan] == 'E' &&
                                 scan + 1u < size && data[scan + 1u] == 'I')) {
                            ++scan;
                        }
                        if (scan + 1u < size && data[scan] == 'E' &&
                            data[scan + 1u] == 'I') {
                            end = scan + 2u;
                        }
                    }
                } else if (filter[0] == '\0') {
                    ++pos;
                    continue;
                } else {
                    size_t scan = data_start;
                    while (scan + 1u < size &&
                           !(data[scan] == 'E' && data[scan + 1u] == 'I' &&
                             qw_pdf_view_inline_delimiter(data[scan - 1u]))) {
                        ++scan;
                    }
                    payload_start = data_start;
                    payload_size = scan > data_start ? scan - data_start : 0u;
                    end = scan + 2u;
                }
                if (end == 0u || payload_size == 0u) {
                    ++pos;
                    continue;
                }
                if (count == capacity) {
                    size_t next = capacity == 0u ? 4u : capacity * 2u;
                    QwPdfViewInlineImage *grown =
                        (QwPdfViewInlineImage *)realloc(items,
                                                        next * sizeof(*items));
                    if (grown == NULL) {
                        qw_pdf_view_page_inline_images_free(out_images);
                        free(items);
                        return QW_STATUS_ERR_OUT_OF_MEMORY;
                    }
                    items = grown;
                    capacity = next;
                }
                {
                    QwPdfViewInlineImage *item = &items[count];
                    uint8_t *copy = (uint8_t *)malloc(payload_size);
                    if (copy == NULL) {
                        qw_pdf_view_page_inline_images_free(out_images);
                        free(items);
                        return QW_STATUS_ERR_OUT_OF_MEMORY;
                    }
                    memcpy(copy, data + payload_start, payload_size);
                    memset(item, 0, sizeof(*item));
                    item->offset = bi;
                    item->end_offset = end;
                    item->image.data = copy;
                    item->image.size = payload_size;
                    item->image.media_type =
                        qw_pdf_view_strdup(filter[0] == '\0'
                                               ? "application/octet-stream"
                                               : "image/jpeg");
                    item->image.is_encoded = filter[0] == '\0' ? 0 : 1;
                    item->image.width = (uint32_t)width;
                    item->image.height = (uint32_t)height;
                    item->image.bits_per_component = (int)bpc;
                    item->image.color_components =
                        qw_pdf_view_inline_components(cs);
                    ++count;
                }
                pos = end;
            }
        }
    }
    out_images->items = items;
    out_images->count = count;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_inline_images_free(
    QwPdfViewPageInlineImages *images) {
    size_t i;
    if (images == NULL) {
        return;
    }
    for (i = 0u; i < images->count; ++i) {
        free((void *)images->items[i].image.data);
        free((void *)images->items[i].image.media_type);
    }
    free(images->items);
    memset(images, 0, sizeof(*images));
}


#define QW_PDF_VIEW_MESH_MAX_VERTICES 4096u

static int qw_pdf_view_bits(const uint8_t *data, size_t size, size_t *bit,
                            int count, uint32_t *out) {
    uint32_t value = 0u;
    int i;
    for (i = 0; i < count; ++i) {
        size_t index = *bit >> 3;
        if (index >= size) {
            return 0;
        }
        value = (value << 1) |
                ((uint32_t)(data[index] >> (7u - (*bit & 7u))) & 1u);
        ++*bit;
    }
    *out = value;
    return 1;
}

static double qw_pdf_view_mesh_decode(uint32_t raw, int bits, double low,
                                      double high) {
    double maximum = bits >= 32 ? 4294967295.0 : (double)((1ull << bits) - 1ull);
    return low + (double)raw / maximum * (high - low);
}

static void qw_pdf_view_mesh_colour(const double *components, size_t count,
                                    double rgb[3]) {
    if (count == 1u) {
        rgb[0] = components[0];
        rgb[1] = components[0];
        rgb[2] = components[0];
    } else if (count == 3u) {
        rgb[0] = components[0];
        rgb[1] = components[1];
        rgb[2] = components[2];
    } else {
        rgb[0] = (1.0 - components[0]) * (1.0 - components[3]);
        rgb[1] = (1.0 - components[1]) * (1.0 - components[3]);
        rgb[2] = (1.0 - components[2]) * (1.0 - components[3]);
    }
}


static int qw_pdf_view_mesh_read_vertex(const uint8_t *data, size_t size,
                                        size_t *bit, int bits_coordinate,
                                        int bits_component, size_t components,
                                        const double *ranges,
                                        QwPdfViewMeshVertex *out) {
    uint32_t raw;
    double component_values[4];
    size_t c;

    if (!qw_pdf_view_bits(data, size, bit, bits_coordinate, &raw)) {
        return 0;
    }
    out->x = qw_pdf_view_mesh_decode(raw, bits_coordinate, ranges[0],
                                     ranges[1]);
    if (!qw_pdf_view_bits(data, size, bit, bits_coordinate, &raw)) {
        return 0;
    }
    out->y = qw_pdf_view_mesh_decode(raw, bits_coordinate, ranges[2],
                                     ranges[3]);
    for (c = 0u; c < components; ++c) {
        if (!qw_pdf_view_bits(data, size, bit, bits_component, &raw)) {
            return 0;
        }
        component_values[c] = qw_pdf_view_mesh_decode(
            raw, bits_component, ranges[4u + 2u * c],
            ranges[4u + 2u * c + 1u]);
    }
    qw_pdf_view_mesh_colour(component_values, components, out->rgb);
    return 1;
}


static void qw_pdf_view_mesh_bezier(double out[2], const double p0[2],
                                    const double p1[2], const double p2[2],
                                    const double p3[2], double t) {
    double u = 1.0 - t;
    double b0 = u * u * u;
    double b1 = 3.0 * u * u * t;
    double b2 = 3.0 * u * t * t;
    double b3 = t * t * t;
    out[0] = b0 * p0[0] + b1 * p1[0] + b2 * p2[0] + b3 * p3[0];
    out[1] = b0 * p0[1] + b1 * p1[1] + b2 * p2[1] + b3 * p3[1];
}

QwStatus qw_pdf_view_mesh_in_scope(const QwPdfViewDoc *doc,
                                   const QwPdfViewScope *scope,
                                   const char *name,
                                   QwPdfViewMesh *out_mesh) {
    QwPdfObj *shading;
    QwPdfObj *decode;
    QwBuffer buffer;
    QwError error;
    size_t bit = 0u;
    int shading_type;
    int bits_coordinate;
    int bits_component;
    int bits_flag = 0;
    size_t components;
    size_t vertex_count = 0u;
    size_t triangle_count = 0u;
    QwPdfViewMeshVertex *vertices;
    QwPdfViewMeshTriangle *triangles;
    double ranges[16];
    size_t range_count;

    if (doc == NULL || doc->document == NULL || scope == NULL ||
        name == NULL || out_mesh == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    shading = qw_pdf_view_scope_shading_dict(doc->document, scope->resources,
                                             name);
    if (shading == NULL) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    shading_type = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_dict_get(doc->document, shading, "ShadingType"),
        0);
    if (shading_type != 4 && shading_type != 5 && shading_type != 6 &&
        shading_type != 7) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    {
        QwPdfObj *color_space = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, shading,
                                           "ColorSpace"));
        const char *cs_name = qw_pdf_obj_name(doc->document, color_space);
        if (cs_name == NULL) {
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        if (strcmp(cs_name, "DeviceRGB") == 0 ||
            strcmp(cs_name, "CalRGB") == 0) {
            components = 3u;
        } else if (strcmp(cs_name, "DeviceGray") == 0 ||
                   strcmp(cs_name, "CalGray") == 0) {
            components = 1u;
        } else if (strcmp(cs_name, "DeviceCMYK") == 0) {
            components = 4u;
        } else {
            return QW_STATUS_ERR_UNSUPPORTED;
        }
    }
    bits_coordinate = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_dict_get(doc->document, shading,
                                       "BitsPerCoordinate"), 0);
    bits_component = (int)qw_pdf_obj_int(
        doc->document, qw_pdf_dict_get(doc->document, shading,
                                       "BitsPerComponent"), 0);
    if (bits_coordinate <= 0 || bits_coordinate > 32 ||
        bits_component <= 0 || bits_component > 32) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    if (shading_type == 4 || shading_type == 6 || shading_type == 7) {
        bits_flag = (int)qw_pdf_obj_int(
            doc->document, qw_pdf_dict_get(doc->document, shading,
                                           "BitsPerFlag"), 0);
        if (bits_flag <= 0 || bits_flag > 8) {
            return QW_STATUS_ERR_UNSUPPORTED;
        }
    }
    decode = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, shading,
                                            "Decode"));
    range_count = 0u;
    if (decode != NULL && decode->kind == QW_PDF_ARRAY) {
        range_count = decode->value.array.count;
        if (range_count > 16u) range_count = 16u;
        for (size_t r = 0u; r < range_count; ++r) {
            ranges[r] = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, decode, r), 0.0);
        }
    }
    if (range_count < 4u + 2u * components) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    if (qw_pdf_stream_decode(doc->document, shading, &buffer, &error) !=
        QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return QW_STATUS_ERR_DECODE;
    }
    vertices = (QwPdfViewMeshVertex *)calloc(QW_PDF_VIEW_MESH_MAX_VERTICES,
                                             sizeof(QwPdfViewMeshVertex));
    triangles = (QwPdfViewMeshTriangle *)calloc(QW_PDF_VIEW_MESH_MAX_VERTICES,
                                                sizeof(QwPdfViewMeshTriangle));
    if (vertices == NULL || triangles == NULL) {
        free(vertices);
        free(triangles);
        qw_buffer_free(&buffer);
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    if (shading_type == 4) {
        size_t pending[3];
        size_t pending_count = 0u;

        while (bit + (size_t)bits_flag < buffer.size * 8u) {
            uint32_t flag;
            QwPdfViewMeshVertex vertex;
            size_t index;

            if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit, bits_flag,
                                  &flag)) {
                break;
            }
            if (flag > 2u || vertex_count >= QW_PDF_VIEW_MESH_MAX_VERTICES) {
                break;
            }
            if (!qw_pdf_view_mesh_read_vertex(
                    buffer.data, buffer.size, &bit, bits_coordinate,
                    bits_component, components, ranges, &vertex)) {
                break;
            }
            index = vertex_count;
            vertices[vertex_count++] = vertex;
            if (pending_count < 3u) {
                pending[pending_count++] = index;
            }
            if (pending_count == 3u) {
                triangles[triangle_count].v0 = (uint32_t)pending[0];
                triangles[triangle_count].v1 = (uint32_t)pending[1];
                triangles[triangle_count].v2 = (uint32_t)pending[2];
                ++triangle_count;
                if (flag == 0u) {
                    pending_count = 0u;
                } else {
                    pending[0] = pending[1];
                    pending[1] = pending[2];
                    pending_count = 2u;
                }
            }
        }
    } else if (shading_type == 6) {
        /* Coons patch: 12 boundary control points clockwise, then four corner
         * colours; each patch is byte aligned after its colour values. */
        const int resolution = 6;
        while (bit + (size_t)bits_flag < buffer.size * 8u &&
               vertex_count + (size_t)((resolution + 1) * (resolution + 1)) <=
                   QW_PDF_VIEW_MESH_MAX_VERTICES) {
            uint32_t flag;
            double grid[4][4][2];
            double colours[4][3];
            size_t row;
            size_t column;
            size_t base;
            int corner;

            if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit, bits_flag,
                                  &flag)) {
                break;
            }
            if (flag != 0u) {
                break;
            }
            for (row = 0u; row < 12u; ++row) {
                uint32_t raw_x;
                uint32_t raw_y;
                double x;
                double y;
                size_t index_row;
                size_t index_column;
                if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                      bits_coordinate, &raw_x)) {
                    break;
                }
                if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                      bits_coordinate, &raw_y)) {
                    break;
                }
                x = qw_pdf_view_mesh_decode(raw_x, bits_coordinate, ranges[0],
                                            ranges[1]);
                y = qw_pdf_view_mesh_decode(raw_y, bits_coordinate, ranges[2],
                                            ranges[3]);
                if (row < 4u) {
                    index_row = 0u;
                    index_column = row;
                } else if (row < 7u) {
                    index_row = row - 3u;
                    index_column = 3u;
                } else if (row < 10u) {
                    index_row = 3u;
                    index_column = 9u - row;
                } else {
                    index_row = 12u - row;
                    index_column = 0u;
                }
                grid[index_row][index_column][0] = x;
                grid[index_row][index_column][1] = y;
            }
            if (row < 12u) {
                break;
            }
            /* Interior control points from the Coons boundary. */
            for (row = 1u; row < 3u; ++row) {
                for (column = 1u; column < 3u; ++column) {
                    double u = (double)column / 3.0;
                    double v = (double)row / 3.0;
                    double top[2];
                    double bottom[2];
                    double left[2];
                    double right[2];
                    double corner_tl[2] = {grid[0][0][0], grid[0][0][1]};
                    double corner_tr[2] = {grid[0][3][0], grid[0][3][1]};
                    double corner_bl[2] = {grid[3][0][0], grid[3][0][1]};
                    double corner_br[2] = {grid[3][3][0], grid[3][3][1]};
                    qw_pdf_view_mesh_bezier(top, corner_tl, grid[0][1],
                                            grid[0][2], corner_tr, u);
                    qw_pdf_view_mesh_bezier(bottom, corner_bl, grid[3][1],
                                            grid[3][2], corner_br, u);
                    qw_pdf_view_mesh_bezier(left, corner_tl, grid[1][0],
                                            grid[2][0], corner_bl, v);
                    qw_pdf_view_mesh_bezier(right, corner_tr, grid[1][3],
                                            grid[2][3], corner_br, v);
                    grid[row][column][0] =
                        (1.0 - v) * top[0] + v * bottom[0] +
                        (1.0 - u) * left[0] + u * right[0] -
                        ((1.0 - u) * (1.0 - v) * corner_tl[0] +
                         u * (1.0 - v) * corner_tr[0] +
                         (1.0 - u) * v * corner_bl[0] + u * v * corner_br[0]);
                    grid[row][column][1] =
                        (1.0 - v) * top[1] + v * bottom[1] +
                        (1.0 - u) * left[1] + u * right[1] -
                        ((1.0 - u) * (1.0 - v) * corner_tl[1] +
                         u * (1.0 - v) * corner_tr[1] +
                         (1.0 - u) * v * corner_bl[1] + u * v * corner_br[1]);
                }
            }
            /* Four corner colours: TL, TR, BR, BL. */
            for (corner = 0; corner < 4; ++corner) {
                double components_value[4];
                size_t c;
                for (c = 0u; c < components; ++c) {
                    uint32_t raw;
                    if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                          bits_component, &raw)) {
                        break;
                    }
                    components_value[c] = qw_pdf_view_mesh_decode(
                        raw, bits_component, ranges[4u + 2u * c],
                        ranges[4u + 2u * c + 1u]);
                }
                if (c < components) {
                    break;
                }
                qw_pdf_view_mesh_colour(components_value, components,
                                        colours[corner]);
            }
            if (corner < 4) {
                break;
            }
            bit = (bit + 7u) & ~(size_t)7u;
            base = vertex_count;
            for (row = 0u; row <= (size_t)resolution; ++row) {
                double v = (double)row / (double)resolution;
                for (column = 0u; column <= (size_t)resolution; ++column) {
                    double u = (double)column / (double)resolution;
                    double top[2];
                    double bottom[2];
                    double left[2];
                    double right[2];
                    double corner_tl[2] = {grid[0][0][0], grid[0][0][1]};
                    double corner_tr[2] = {grid[0][3][0], grid[0][3][1]};
                    double corner_bl[2] = {grid[3][0][0], grid[3][0][1]};
                    double corner_br[2] = {grid[3][3][0], grid[3][3][1]};
                    QwPdfViewMeshVertex *vertex =
                        &vertices[vertex_count];
                    size_t c;
                    qw_pdf_view_mesh_bezier(top, corner_tl, grid[0][1],
                                            grid[0][2], corner_tr, u);
                    qw_pdf_view_mesh_bezier(bottom, corner_bl, grid[3][1],
                                            grid[3][2], corner_br, u);
                    qw_pdf_view_mesh_bezier(left, corner_tl, grid[1][0],
                                            grid[2][0], corner_bl, v);
                    qw_pdf_view_mesh_bezier(right, corner_tr, grid[1][3],
                                            grid[2][3], corner_br, v);
                    vertex->x =
                        (1.0 - v) * top[0] + v * bottom[0] +
                        (1.0 - u) * left[0] + u * right[0] -
                        ((1.0 - u) * (1.0 - v) * corner_tl[0] +
                         u * (1.0 - v) * corner_tr[0] +
                         (1.0 - u) * v * corner_bl[0] + u * v * corner_br[0]);
                    vertex->y =
                        (1.0 - v) * top[1] + v * bottom[1] +
                        (1.0 - u) * left[1] + u * right[1] -
                        ((1.0 - u) * (1.0 - v) * corner_tl[1] +
                         u * (1.0 - v) * corner_tr[1] +
                         (1.0 - u) * v * corner_bl[1] + u * v * corner_br[1]);
                    for (c = 0u; c < 3u; ++c) {
                        double tl = colours[0][c];
                        double tr = colours[1][c];
                        double br = colours[2][c];
                        double bl = colours[3][c];
                        vertex->rgb[c] = (1.0 - u) * (1.0 - v) * tl +
                                         u * (1.0 - v) * tr +
                                         (1.0 - u) * v * bl + u * v * br;
                    }
                    ++vertex_count;
                }
            }
            for (row = 0u; row < (size_t)resolution; ++row) {
                for (column = 0u; column < (size_t)resolution; ++column) {
                    uint32_t v0 = (uint32_t)(base + row * (resolution + 1) +
                                             column);
                    uint32_t v1 = v0 + 1u;
                    uint32_t v2 = (uint32_t)(base + (row + 1) *
                                                 (resolution + 1) +
                                             column);
                    uint32_t v3 = v2 + 1u;
                    triangles[triangle_count].v0 = v0;
                    triangles[triangle_count].v1 = v1;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                    triangles[triangle_count].v0 = v1;
                    triangles[triangle_count].v1 = v3;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                }
            }
        }
    } else if (shading_type == 7) {
        /* Tensor-product patch: 16 control points in the ISO order, four
         * corner colours, patch byte alignment. */
        static const int order_i[16] = {0, 0, 0, 0, 1, 2, 3, 3,
                                        3, 3, 2, 1, 1, 1, 2, 2};
        static const int order_j[16] = {0, 1, 2, 3, 3, 3, 3, 2,
                                        1, 0, 0, 0, 1, 2, 2, 1};
        const int resolution = 6;

        while (bit + (size_t)bits_flag < buffer.size * 8u &&
               vertex_count + (size_t)((resolution + 1) * (resolution + 1)) <=
                   QW_PDF_VIEW_MESH_MAX_VERTICES) {
            uint32_t flag;
            double grid[4][4][2];
            double colours[4][3];
            size_t point;
            size_t row;
            size_t column;
            size_t base;
            int corner;

            if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit, bits_flag,
                                  &flag)) {
                break;
            }
            if (flag != 0u) {
                break;
            }
            for (point = 0u; point < 16u; ++point) {
                uint32_t raw_x;
                uint32_t raw_y;
                if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                      bits_coordinate, &raw_x) ||
                    !qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                      bits_coordinate, &raw_y)) {
                    break;
                }
                grid[order_i[point]][order_j[point]][0] =
                    qw_pdf_view_mesh_decode(raw_x, bits_coordinate, ranges[0],
                                            ranges[1]);
                grid[order_i[point]][order_j[point]][1] =
                    qw_pdf_view_mesh_decode(raw_y, bits_coordinate, ranges[2],
                                            ranges[3]);
            }
            if (point < 16u) {
                break;
            }
            for (corner = 0; corner < 4; ++corner) {
                double components_value[4];
                size_t c;
                for (c = 0u; c < components; ++c) {
                    uint32_t raw;
                    if (!qw_pdf_view_bits(buffer.data, buffer.size, &bit,
                                          bits_component, &raw)) {
                        break;
                    }
                    components_value[c] = qw_pdf_view_mesh_decode(
                        raw, bits_component, ranges[4u + 2u * c],
                        ranges[4u + 2u * c + 1u]);
                }
                if (c < components) {
                    break;
                }
                qw_pdf_view_mesh_colour(components_value, components,
                                        colours[corner]);
            }
            if (corner < 4) {
                break;
            }
            bit = (bit + 7u) & ~(size_t)7u;
            base = vertex_count;
            for (row = 0u; row <= (size_t)resolution; ++row) {
                double v = (double)row / (double)resolution;
                double bv[4];
                size_t c;
                bv[0] = (1.0 - v) * (1.0 - v) * (1.0 - v);
                bv[1] = 3.0 * (1.0 - v) * (1.0 - v) * v;
                bv[2] = 3.0 * (1.0 - v) * v * v;
                bv[3] = v * v * v;
                for (column = 0u; column <= (size_t)resolution; ++column) {
                    double u = (double)column / (double)resolution;
                    double bu[4];
                    QwPdfViewMeshVertex *vertex = &vertices[vertex_count];
                    bu[0] = (1.0 - u) * (1.0 - u) * (1.0 - u);
                    bu[1] = 3.0 * (1.0 - u) * (1.0 - u) * u;
                    bu[2] = 3.0 * (1.0 - u) * u * u;
                    bu[3] = u * u * u;
                    vertex->x = 0.0;
                    vertex->y = 0.0;
                    for (c = 0u; c < 4u; ++c) {
                        size_t d;
                        for (d = 0u; d < 4u; ++d) {
                            double weight = bu[c] * bv[d];
                            vertex->x += weight * grid[c][d][0];
                            vertex->y += weight * grid[c][d][1];
                        }
                    }
                    for (c = 0u; c < 3u; ++c) {
                        double tl = colours[0][c];
                        double tr = colours[1][c];
                        double br = colours[2][c];
                        double bl = colours[3][c];
                        vertex->rgb[c] = (1.0 - u) * (1.0 - v) * tl +
                                         u * (1.0 - v) * tr +
                                         (1.0 - u) * v * bl + u * v * br;
                    }
                    ++vertex_count;
                }
            }
            for (row = 0u; row < (size_t)resolution; ++row) {
                for (column = 0u; column < (size_t)resolution; ++column) {
                    uint32_t v0 = (uint32_t)(base + row * (resolution + 1) +
                                             column);
                    uint32_t v1 = v0 + 1u;
                    uint32_t v2 = (uint32_t)(base + (row + 1) *
                                                 (resolution + 1) +
                                             column);
                    uint32_t v3 = v2 + 1u;
                    triangles[triangle_count].v0 = v0;
                    triangles[triangle_count].v1 = v1;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                    triangles[triangle_count].v0 = v1;
                    triangles[triangle_count].v1 = v3;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                }
            }
        }
    } else {
        long long vertices_per_row = qw_pdf_obj_int(
            doc->document, qw_pdf_dict_get(doc->document, shading,
                                           "VerticesPerRow"), 0);
        size_t row;
        size_t rows;

        if (vertices_per_row < 2 ||
            vertices_per_row > (long long)QW_PDF_VIEW_MESH_MAX_VERTICES) {
            free(vertices);
            free(triangles);
            qw_buffer_free(&buffer);
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        while (vertex_count < QW_PDF_VIEW_MESH_MAX_VERTICES) {
            QwPdfViewMeshVertex vertex;
            size_t needed = (size_t)bits_coordinate * 2u +
                            (size_t)bits_component * components;
            if (bit + needed > buffer.size * 8u) {
                break;
            }
            if (!qw_pdf_view_mesh_read_vertex(
                    buffer.data, buffer.size, &bit, bits_coordinate,
                    bits_component, components, ranges, &vertex)) {
                break;
            }
            vertices[vertex_count++] = vertex;
        }
        vertex_count -= vertex_count % (size_t)vertices_per_row;
        rows = vertex_count / (size_t)vertices_per_row;
        if (rows >= 2u) {
            for (row = 0u; row + 1u < rows; ++row) {
                size_t column;
                for (column = 0u; column + 1u < (size_t)vertices_per_row;
                     ++column) {
                    uint32_t v0 = (uint32_t)(row * (size_t)vertices_per_row +
                                             column);
                    uint32_t v1 = v0 + 1u;
                    uint32_t v2 = (uint32_t)((row + 1u) *
                                                 (size_t)vertices_per_row +
                                             column);
                    uint32_t v3 = v2 + 1u;
                    if (triangle_count + 2u > QW_PDF_VIEW_MESH_MAX_VERTICES) {
                        break;
                    }
                    triangles[triangle_count].v0 = v0;
                    triangles[triangle_count].v1 = v1;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                    triangles[triangle_count].v0 = v1;
                    triangles[triangle_count].v1 = v3;
                    triangles[triangle_count].v2 = v2;
                    ++triangle_count;
                }
            }
        }
    }
    qw_buffer_free(&buffer);
    if (triangle_count == 0u) {
        free(vertices);
        free(triangles);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    out_mesh->type = shading_type;
    out_mesh->vertices = vertices;
    out_mesh->vertex_count = vertex_count;
    out_mesh->triangles = triangles;
    out_mesh->triangle_count = triangle_count;
    return QW_STATUS_OK;
}

void qw_pdf_view_mesh_free(QwPdfViewMesh *mesh) {
    if (mesh == NULL) {
        return;
    }
    free(mesh->vertices);
    free(mesh->triangles);
    memset(mesh, 0, sizeof(*mesh));
}


static int qw_pdf_view_page_index_of(QwPdfDocument *document,
                                     QwPdfObj *page_object) {
    long long number;
    size_t i;

    if (page_object == NULL) {
        return -1;
    }
    page_object = qw_pdf_resolve(document, page_object);
    if (page_object == NULL) {
        return -1;
    }
    number = page_object->object_number;
    if (number <= 0) {
        return -1;
    }
    for (i = 0u; i < document->page_count; ++i) {
        QwPdfObj *page = document->pages[i].dict;
        if (page != NULL && page->object_number == number) {
            return (int)i;
        }
    }
    return -1;
}

/* Resolves a destination: explicit array or named via the name tree. */
static QwPdfObj *qw_pdf_view_named_destination(QwPdfDocument *document,
                                               const char *name) {
    QwPdfObj *root = document->root;
    QwPdfObj *names;
    QwPdfObj *dests;
    size_t i;

    if (root == NULL || name == NULL) {
        return NULL;
    }
    names = qw_pdf_resolve(document,
                           qw_pdf_dict_get(document, root, "Names"));
    if (names != NULL && names->kind == QW_PDF_DICT) {
        dests = qw_pdf_resolve(document,
                               qw_pdf_dict_get(document, names, "Dests"));
        if (dests != NULL && dests->kind == QW_PDF_DICT) {
            QwPdfObj *pairs = qw_pdf_resolve(
                document, qw_pdf_dict_get(document, dests, "Names"));
            if (pairs != NULL && pairs->kind == QW_PDF_ARRAY) {
                dests = pairs;
            } else {
                for (i = 0u; i < dests->value.dict.count; ++i) {
                    if (strcmp(dests->value.dict.entries[i].key, name) == 0) {
                        return qw_pdf_resolve(
                            document, dests->value.dict.entries[i].value);
                    }
                }
            }
        }
        if (dests != NULL && dests->kind == QW_PDF_ARRAY) {
            size_t pair;
            for (pair = 0u; pair + 1u < dests->value.array.count; pair += 2u) {
                QwPdfObj *key = qw_pdf_resolve(
                    document, qw_pdf_array_get(document, dests, pair));
                const char *key_text = qw_pdf_string_text(document, key);
                if (key_text != NULL && strcmp(key_text, name) == 0) {
                    return qw_pdf_resolve(
                        document, qw_pdf_array_get(document, dests,
                                                   pair + 1u));
                }
            }
        }
    }
    dests = qw_pdf_resolve(document,
                           qw_pdf_dict_get(document, root, "Dests"));
    if (dests != NULL && dests->kind == QW_PDF_DICT) {
        for (i = 0u; i < dests->value.dict.count; ++i) {
            if (strcmp(dests->value.dict.entries[i].key, name) == 0) {
                return qw_pdf_resolve(document,
                                      dests->value.dict.entries[i].value);
            }
        }
    }
    return NULL;
}

static void qw_pdf_view_resolve_dest(QwPdfDocument *document, QwPdfObj *dest,
                                     int *has_destination, size_t *page_index,
                                     int *has_xy, double *x, double *y) {
    QwPdfObj *array;
    QwPdfObj *first;
    QwPdfObj *second;
    int index;

    *has_destination = 0;
    *has_xy = 0;
    if (dest == NULL) {
        return;
    }
    dest = qw_pdf_resolve(document, dest);
    if (dest == NULL) {
        return;
    }
    if (dest->kind == QW_PDF_STRING || dest->kind == QW_PDF_NAME) {
        dest = qw_pdf_view_named_destination(document,
                                             qw_pdf_string_text(document, dest));
        dest = qw_pdf_resolve(document, dest);
    }
    if (dest == NULL || dest->kind != QW_PDF_ARRAY ||
        dest->value.array.count == 0u) {
        return;
    }
    array = dest;
    first = qw_pdf_resolve(document,
                           qw_pdf_array_get(document, array, 0u));
    index = qw_pdf_view_page_index_of(document, first);
    if (index < 0) {
        return;
    }
    *has_destination = 1;
    *page_index = (size_t)index;
    second = qw_pdf_resolve(document,
                            qw_pdf_array_get(document, array, 1u));
    if (second != NULL && second->kind == QW_PDF_NAME) {
        const char *style = qw_pdf_obj_name(document, second);
        if (style != NULL && strcmp(style, "XYZ") == 0 &&
            array->value.array.count >= 4u) {
            *x = qw_pdf_obj_number(document,
                                   qw_pdf_array_get(document, array, 2u), 0.0);
            *y = qw_pdf_obj_number(document,
                                   qw_pdf_array_get(document, array, 3u), 0.0);
            *has_xy = 1;
        }
    }
}

static QwStatus qw_pdf_view_outline_level(QwPdfDocument *document,
                                          QwPdfObj *first, int depth,
                                          QwPdfViewOutlineItem **out_items,
                                          size_t *out_count);

static QwStatus qw_pdf_view_outline_one(QwPdfDocument *document,
                                        QwPdfObj *item, int depth,
                                        QwPdfViewOutlineItem *out) {
    QwPdfObj *title;
    QwPdfObj *dest;
    QwPdfObj *action;
    const char *text;

    memset(out, 0, sizeof(*out));
    title = qw_pdf_dict_get(document, item, "Title");
    text = qw_pdf_string_text(document, title);
    out->title = qw_pdf_view_strdup(text != NULL ? text : "");
    if (out->title == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    dest = qw_pdf_dict_get(document, item, "Dest");
    if (dest == NULL) {
        action = qw_pdf_resolve(document,
                                qw_pdf_dict_get(document, item, "A"));
        if (action != NULL && action->kind == QW_PDF_DICT) {
            dest = qw_pdf_dict_get(document, action, "D");
        }
    }
    qw_pdf_view_resolve_dest(document, dest, &out->has_destination,
                             &out->page_index, &out->has_xy, &out->x,
                             &out->y);
    out->open = qw_pdf_obj_int(document,
                               qw_pdf_dict_get(document, item, "Count"), 0) >= 0;
    {
        QwPdfObj *child = qw_pdf_resolve(document,
                                         qw_pdf_dict_get(document, item,
                                                         "First"));
        if (child != NULL && depth < 8) {
            if (qw_pdf_view_outline_level(document, child, depth + 1,
                                          &out->children,
                                          &out->child_count) != QW_STATUS_OK) {
                free(out->title);
                out->title = NULL;
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
        }
    }
    return QW_STATUS_OK;
}

static QwStatus qw_pdf_view_outline_level(QwPdfDocument *document,
                                          QwPdfObj *first, int depth,
                                          QwPdfViewOutlineItem **out_items,
                                          size_t *out_count) {
    QwPdfObj *item = first;
    QwPdfViewOutlineItem *items = NULL;
    size_t count = 0u;
    size_t capacity = 0u;

    while (item != NULL && count < 512u) {
        QwPdfViewOutlineItem entry;
        item = qw_pdf_resolve(document, item);
        if (item == NULL || item->kind != QW_PDF_DICT) {
            break;
        }
        if (qw_pdf_view_outline_one(document, item, depth, &entry) !=
            QW_STATUS_OK) {
            qw_pdf_view_outline_free(items, count);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (count == capacity) {
            size_t next = capacity == 0u ? 8u : capacity * 2u;
            QwPdfViewOutlineItem *grown = (QwPdfViewOutlineItem *)realloc(
                items, next * sizeof(QwPdfViewOutlineItem));
            if (grown == NULL) {
                free(entry.title);
                qw_pdf_view_outline_free(items, count);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
            items = grown;
            capacity = next;
        }
        items[count++] = entry;
        item = qw_pdf_dict_get(document, item, "Next");
    }
    *out_items = items;
    *out_count = count;
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_outline(const QwPdfViewDoc *doc,
                             QwPdfViewOutlineItem **out_items,
                             size_t *out_count) {
    QwPdfObj *root;
    QwPdfObj *outlines;
    QwPdfObj *first;

    if (doc == NULL || doc->document == NULL || out_items == NULL ||
        out_count == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_items = NULL;
    *out_count = 0u;
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    root = qw_pdf_resolve(doc->document, doc->document->root);
    if (root == NULL) {
        return QW_STATUS_OK;
    }
    outlines = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, root,
                                              "Outlines"));
    if (outlines == NULL || outlines->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    first = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, outlines, "First"));
    if (first == NULL) {
        return QW_STATUS_OK;
    }
    return qw_pdf_view_outline_level(doc->document, first, 0, out_items,
                                     out_count);
}

void qw_pdf_view_outline_free(QwPdfViewOutlineItem *items, size_t count) {
    size_t i;
    if (items == NULL) {
        return;
    }
    for (i = 0u; i < count; ++i) {
        free(items[i].title);
        qw_pdf_view_outline_free(items[i].children, items[i].child_count);
    }
    free(items);
}

QwStatus qw_pdf_view_page_links(const QwPdfViewDoc *doc, size_t index,
                                QwPdfViewPageLinks *out_links) {
    const QwPdfPage *page;
    QwPdfObj *annots;
    QwPdfViewLink *items = NULL;
    size_t count = 0u;
    size_t capacity = 0u;
    size_t i;

    if (doc == NULL || doc->document == NULL || out_links == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    page = qw_pdf_page(doc->document, index);
    if (page == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    memset(out_links, 0, sizeof(*out_links));
    out_links->struct_size = sizeof(*out_links);
    annots = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, page->dict,
                                            "Annots"));
    if (annots == NULL || annots->kind != QW_PDF_ARRAY) {
        return QW_STATUS_OK;
    }
    for (i = 0u; i < annots->value.array.count; ++i) {
        QwPdfObj *annotation = qw_pdf_resolve(
            doc->document, qw_pdf_array_get(doc->document, annots, i));
        QwPdfObj *rect;
        const char *subtype;
        QwPdfViewLink link;
        QwPdfObj *dest;
        QwPdfObj *action;
        QwPdfObj *uri;

        if (annotation == NULL || annotation->kind != QW_PDF_DICT) {
            continue;
        }
        subtype = qw_pdf_obj_name(
            doc->document, qw_pdf_dict_get(doc->document, annotation,
                                           "Subtype"));
        if (subtype == NULL || strcmp(subtype, "Link") != 0) {
            continue;
        }
        memset(&link, 0, sizeof(link));
        rect = qw_pdf_resolve(doc->document,
                              qw_pdf_dict_get(doc->document, annotation,
                                              "Rect"));
        if (rect != NULL && rect->kind == QW_PDF_ARRAY &&
            rect->value.array.count == 4u) {
            link.rect.x0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 0u), 0.0);
            link.rect.y0 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 1u), 0.0);
            link.rect.x1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 2u), 0.0);
            link.rect.y1 = qw_pdf_obj_number(
                doc->document, qw_pdf_array_get(doc->document, rect, 3u), 0.0);
        }
        dest = qw_pdf_dict_get(doc->document, annotation, "Dest");
        action = qw_pdf_resolve(doc->document,
                                qw_pdf_dict_get(doc->document, annotation,
                                                "A"));
        if (action != NULL && action->kind == QW_PDF_DICT) {
            uri = qw_pdf_dict_get(doc->document, action, "URI");
            if (uri != NULL) {
                const char *text = qw_pdf_string_text(doc->document, uri);
                link.kind = 2;
                link.uri = qw_pdf_view_strdup(text != NULL ? text : "");
                if (link.uri == NULL) {
                    qw_pdf_view_page_links_free(out_links);
                    free(items);
                    return QW_STATUS_ERR_OUT_OF_MEMORY;
                }
            } else if (dest == NULL) {
                dest = qw_pdf_dict_get(doc->document, action, "D");
            }
        }
        if (link.kind == 0) {
            int has_dest = 0;
            qw_pdf_view_resolve_dest(doc->document, dest, &has_dest,
                                     &link.page_index, &link.has_xy, &link.x,
                                     &link.y);
            if (has_dest) {
                link.kind = 1;
            }
        }
        if (count == capacity) {
            size_t next = capacity == 0u ? 4u : capacity * 2u;
            QwPdfViewLink *grown = (QwPdfViewLink *)realloc(
                items, next * sizeof(QwPdfViewLink));
            if (grown == NULL) {
                free(link.uri);
                qw_pdf_view_page_links_free(out_links);
                free(items);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
            items = grown;
            capacity = next;
        }
        items[count++] = link;
    }
    out_links->items = items;
    out_links->count = count;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_links_free(QwPdfViewPageLinks *links) {
    size_t i;
    if (links == NULL) {
        return;
    }
    for (i = 0u; i < links->count; ++i) {
        free(links->items[i].uri);
    }
    free(links->items);
    memset(links, 0, sizeof(*links));
}


QwStatus qw_pdf_view_page_labels(const QwPdfViewDoc *doc,
                                 QwPdfViewPageLabel **out_items,
                                 size_t *out_count) {
    QwPdfObj *root;
    QwPdfObj *labels;
    QwPdfObj *nums;
    QwPdfViewPageLabel *items = NULL;
    size_t count = 0u;
    size_t i;

    if (doc == NULL || doc->document == NULL || out_items == NULL ||
        out_count == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_items = NULL;
    *out_count = 0u;
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    root = qw_pdf_resolve(doc->document, doc->document->root);
    if (root == NULL) {
        return QW_STATUS_OK;
    }
    labels = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, root,
                                            "PageLabels"));
    if (labels == NULL || labels->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    nums = qw_pdf_resolve(doc->document,
                          qw_pdf_dict_get(doc->document, labels, "Nums"));
    if (nums == NULL || nums->kind != QW_PDF_ARRAY) {
        return QW_STATUS_OK;
    }
    if (nums->value.array.count == 0u) {
        return QW_STATUS_OK;
    }
    items = (QwPdfViewPageLabel *)calloc(nums->value.array.count / 2u + 1u,
                                         sizeof(QwPdfViewPageLabel));
    if (items == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    for (i = 0u; i + 1u < nums->value.array.count; i += 2u) {
        long long start = qw_pdf_obj_int(
            doc->document, qw_pdf_array_get(doc->document, nums, i), -1);
        QwPdfObj *definition = qw_pdf_resolve(
            doc->document, qw_pdf_array_get(doc->document, nums, i + 1u));
        QwPdfObj *style;
        QwPdfObj *prefix;
        const char *text;

        if (start < 0 || definition == NULL ||
            definition->kind != QW_PDF_DICT) {
            continue;
        }
        items[count].start_page = (size_t)start;
        style = qw_pdf_dict_get(doc->document, definition, "S");
        items[count].style = 0;
        if (style != NULL) {
            const char *name = qw_pdf_obj_name(doc->document, style);
            if (name != NULL) {
                if (strcmp(name, "R") == 0) items[count].style = 1;
                else if (strcmp(name, "r") == 0) items[count].style = 2;
                else if (strcmp(name, "A") == 0) items[count].style = 3;
                else if (strcmp(name, "a") == 0) items[count].style = 4;
            }
        }
        items[count].start_number = (int)qw_pdf_obj_int(
            doc->document, qw_pdf_dict_get(doc->document, definition, "St"),
            1);
        prefix = qw_pdf_dict_get(doc->document, definition, "P");
        text = qw_pdf_string_text(doc->document, prefix);
        items[count].prefix = qw_pdf_view_strdup(text != NULL ? text : "");
        if (items[count].prefix == NULL) {
            qw_pdf_view_page_labels_free(items, count);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        ++count;
    }
    *out_items = items;
    *out_count = count;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_labels_free(QwPdfViewPageLabel *items, size_t count) {
    size_t i;
    if (items == NULL) {
        return;
    }
    for (i = 0u; i < count; ++i) {
        free(items[i].prefix);
    }
    free(items);
}

QwStatus qw_pdf_view_preferences(const QwPdfViewDoc *doc,
                                 QwPdfViewPreferences *out_prefs) {
    QwPdfObj *root;
    QwPdfObj *prefs;

    if (doc == NULL || doc->document == NULL || out_prefs == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    memset(out_prefs, 0, sizeof(*out_prefs));
    root = qw_pdf_resolve(doc->document, doc->document->root);
    if (root == NULL) {
        return QW_STATUS_OK;
    }
    prefs = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, root,
                                           "ViewerPreferences"));
    if (prefs == NULL || prefs->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    {
        QwPdfObj *value = qw_pdf_dict_get(doc->document, prefs, "HideToolbar");
        out_prefs->hide_toolbar = value != NULL && value->kind == QW_PDF_BOOL &&
                                  value->value.boolean != 0;
        value = qw_pdf_dict_get(doc->document, prefs, "HideMenubar");
        out_prefs->hide_menubar = value != NULL && value->kind == QW_PDF_BOOL &&
                                  value->value.boolean != 0;
        value = qw_pdf_dict_get(doc->document, prefs, "HideWindowUI");
        out_prefs->hide_window_ui = value != NULL &&
                                    value->kind == QW_PDF_BOOL &&
                                    value->value.boolean != 0;
        value = qw_pdf_dict_get(doc->document, prefs, "FitWindow");
        out_prefs->fit_window = value != NULL && value->kind == QW_PDF_BOOL &&
                                value->value.boolean != 0;
        value = qw_pdf_dict_get(doc->document, prefs, "DisplayDocTitle");
        out_prefs->display_doc_title = value != NULL &&
                                       value->kind == QW_PDF_BOOL &&
                                       value->value.boolean != 0;
        value = qw_pdf_dict_get(doc->document, prefs, "Direction");
        {
            const char *name = qw_pdf_obj_name(doc->document, value);
            out_prefs->direction =
                name != NULL && strcmp(name, "R2L") == 0 ? 1 : 0;
        }
        value = qw_pdf_dict_get(doc->document, prefs, "PrintScaling");
        {
            const char *name = qw_pdf_obj_name(doc->document, value);
            out_prefs->print_scaling_none =
                name != NULL && strcmp(name, "None") == 0;
        }
    }
    return QW_STATUS_OK;
}



static QwStatus qw_pdf_view_font_lookup(const QwPdfViewDoc *doc,
                                        size_t page_index, const char *name,
                                        QwPdfViewScope **out_scope,
                                        QwPdfObj **out_font);



QwStatus qw_pdf_view_font_is_type3(const QwPdfViewDoc *doc, size_t page_index,
                                   const char *font_name, int *out_is_type3) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    const char *subtype;
    QwStatus status;

    if (out_is_type3 == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    subtype = qw_pdf_obj_name(doc->document,
                              qw_pdf_dict_get(doc->document, font, "Subtype"));
    *out_is_type3 = subtype != NULL && strcmp(subtype, "Type3") == 0;
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_type3_glyph(const QwPdfViewDoc *doc, size_t page_index,
                                 const char *font_name, uint32_t code,
                                 QwPdfViewType3Glyph *out_glyph) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    QwPdfObj *char_procs;
    QwPdfObj *stream = NULL;
    QwBuffer buffer;
    QwError error;
    QwStatus status;
    char name[64];
    size_t i;
    int have_name = 0;

    if (out_glyph == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    if (qw_pdf_font_code_glyph_name(doc->document, font, code, name,
                                    sizeof(name)) == QW_STATUS_OK) {
        have_name = 1;
    }
    if (!have_name) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    char_procs = qw_pdf_resolve(
        doc->document, qw_pdf_dict_get(doc->document, font, "CharProcs"));
    if (char_procs == NULL || char_procs->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < char_procs->value.dict.count; ++i) {
        if (strcmp(char_procs->value.dict.entries[i].key, name) == 0) {
            stream = qw_pdf_resolve(doc->document,
                                    char_procs->value.dict.entries[i].value);
            break;
        }
    }
    if (stream == NULL || stream->kind != QW_PDF_STREAM) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    status = qw_pdf_stream_decode(doc->document, stream, &buffer, &error);
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        qw_pdf_view_scope_free(scope);
        return status;
    }
    {
        uint8_t *copy = (uint8_t *)qw_arena_alloc(
            doc->arena, buffer.size == 0u ? 1u : buffer.size, 1);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (buffer.size != 0u) {
            memcpy(copy, buffer.data, buffer.size);
        }
        memset(out_glyph, 0, sizeof(*out_glyph));
        out_glyph->struct_size = sizeof(*out_glyph);
        out_glyph->content = copy;
        out_glyph->size = buffer.size;
    }
    qw_buffer_free(&buffer);
    {
        QwPdfObj *matrix = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, font, "FontMatrix"));
        if (matrix != NULL && matrix->kind == QW_PDF_ARRAY &&
            matrix->value.array.count >= 6u) {
            size_t m;
            for (m = 0u; m < 6u; ++m) {
                out_glyph->matrix[m] = qw_pdf_obj_number(
                    doc->document,
                    qw_pdf_array_get(doc->document, matrix, m),
                    m == 0u || m == 3u ? 0.001 : 0.0);
            }
            out_glyph->has_matrix = 1;
        }
    }
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_OK;
}


static uint16_t qw_pdf_view_scope_advance(QwPdfDocument *document,
                                          QwPdfObj *font, uint32_t code) {
    QwPdfObj *target = font;
    const char *subtype = qw_pdf_obj_name(
        document, qw_pdf_dict_get(document, font, "Subtype"));
    if (subtype != NULL && strcmp(subtype, "Type0") == 0) {
        QwPdfObj *descendants = qw_pdf_resolve(
            document, qw_pdf_dict_get(document, font, "DescendantFonts"));
        if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
            descendants->value.array.count > 0u) {
            QwPdfObj *child = qw_pdf_resolve(
                document, descendants->value.array.items[0]);
            QwPdfObj *w_array;
            double default_width = qw_pdf_obj_number(
                document, qw_pdf_dict_get(document, child, "DW"), 1000.0);
            if (child == NULL || child->kind != QW_PDF_DICT) {
                return 1000u;
            }
            w_array = qw_pdf_resolve(
                document, qw_pdf_dict_get(document, child, "W"));
            if (w_array != NULL && w_array->kind == QW_PDF_ARRAY) {
                size_t i = 0u;
                while (i < w_array->value.array.count) {
                    double first = qw_pdf_obj_number(
                        document,
                        qw_pdf_resolve(document,
                                       w_array->value.array.items[i]), -1.0);
                    QwPdfObj *next;
                    if (first < 0.0 || i + 1u >= w_array->value.array.count) {
                        break;
                    }
                    next = qw_pdf_resolve(document,
                                          w_array->value.array.items[i + 1u]);
                    if (next != NULL && next->kind == QW_PDF_ARRAY) {
                        if (code >= (uint32_t)first &&
                            code - (uint32_t)first < next->value.array.count) {
                            double width = qw_pdf_obj_number(
                                document,
                                qw_pdf_resolve(document,
                                               next->value.array
                                                   .items[code -
                                                          (uint32_t)first]),
                                default_width);
                            return (uint16_t)width;
                        }
                        i += 2u;
                    } else {
                        double last = qw_pdf_obj_number(document, next, -1.0);
                        double width = i + 2u < w_array->value.array.count
                                           ? qw_pdf_obj_number(
                                                 document,
                                                 qw_pdf_resolve(
                                                     document,
                                                     w_array->value.array
                                                         .items[i + 2u]),
                                                 default_width)
                                           : default_width;
                        if (last >= first && code >= (uint32_t)first &&
                            code <= (uint32_t)last) {
                            return (uint16_t)width;
                        }
                        i += 3u;
                    }
                }
            }
            return (uint16_t)default_width;
        }
        return 500u;
    }
    {
        QwPdfObj *widths = qw_pdf_resolve(
            document, qw_pdf_dict_get(document, target, "Widths"));
        double first = qw_pdf_obj_number(
            document, qw_pdf_dict_get(document, target, "FirstChar"), -1.0);
        if (widths != NULL && widths->kind == QW_PDF_ARRAY && first >= 0.0 &&
            code >= (uint32_t)first &&
            code - (uint32_t)first < widths->value.array.count) {
            return (uint16_t)qw_pdf_obj_number(
                document, qw_pdf_resolve(document,
                                         widths->value.array
                                             .items[code - (uint32_t)first]),
                500.0);
        }
    }
    return 0u;
}

static QwStatus qw_pdf_view_scope_font(const QwPdfViewDoc *doc,
                                       const QwPdfViewScope *scope,
                                       const char *name, QwPdfObj **out_font);
QwStatus qw_pdf_view_font_program_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *name,
    QwPdfViewFontProgram *out_program);

QwStatus qw_pdf_view_text_run_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *font_name,
    const uint8_t *text, size_t length, QwPdfViewFontProgram *out_program,
    QwPdfViewGlyph **out_glyphs, size_t *out_count) {
    QwPdfObj *font = NULL;
    const char *subtype;
    int type0;
    size_t code_size;
    size_t count;
    QwPdfViewGlyph *glyphs;
    size_t i;
    QwStatus status;

    if (out_program == NULL || out_glyphs == NULL || out_count == NULL ||
        text == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_glyphs = NULL;
    *out_count = 0u;
    status = qw_pdf_view_scope_font(doc, scope, font_name, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    status = qw_pdf_view_font_program_in_scope(doc, scope, font_name,
                                               out_program);
    if (status != QW_STATUS_OK) {
        return status;
    }
    subtype = qw_pdf_obj_name(doc->document,
                              qw_pdf_dict_get(doc->document, font, "Subtype"));
    type0 = subtype != NULL && strcmp(subtype, "Type0") == 0;
    code_size = type0 ? 2u : 1u;
    count = length / code_size;
    if (count == 0u) {
        return QW_STATUS_OK;
    }
    glyphs = (QwPdfViewGlyph *)calloc(count, sizeof(QwPdfViewGlyph));
    if (glyphs == NULL) {
        return QW_STATUS_ERR_OUT_OF_MEMORY;
    }
    for (i = 0u; i < count; ++i) {
        uint32_t code = text[i * code_size];
        uint32_t gid = 0u;
        if (type0) {
            code = ((uint32_t)text[i * 2u] << 8) | text[i * 2u + 1u];
            if (out_program->is_cff) {
                qw_pdf_cff_gid_for_cid(out_program->data, out_program->size,
                                       code, &gid);
            } else {
                QwPdfObj *descendants = qw_pdf_resolve(
                    doc->document,
                    qw_pdf_dict_get(doc->document, font, "DescendantFonts"));
                QwPdfObj *child =
                    descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
                            descendants->value.array.count > 0u
                        ? qw_pdf_resolve(doc->document,
                                         descendants->value.array.items[0])
                        : NULL;
                QwPdfObj *map = child != NULL
                                    ? qw_pdf_resolve(
                                          doc->document,
                                          qw_pdf_dict_get(doc->document, child,
                                                          "CIDToGIDMap"))
                                    : NULL;
                if (map != NULL && map->kind == QW_PDF_STREAM) {
                    QwBuffer buffer;
                    QwError error;
                    qw_error_clear(&error);
                    qw_buffer_init(&buffer);
                    if (qw_pdf_stream_decode(doc->document, map, &buffer,
                                             &error) == QW_STATUS_OK &&
                        (size_t)code * 2u + 2u <= buffer.size) {
                        gid = ((uint32_t)buffer.data[(size_t)code * 2u] << 8) |
                              buffer.data[(size_t)code * 2u + 1u];
                    }
                    qw_buffer_free(&buffer);
                } else {
                    gid = code;
                }
            }
        } else if (out_program->is_cff) {
            char name[64];
            if (qw_pdf_font_code_glyph_name(doc->document, font, code, name,
                                            sizeof(name)) == QW_STATUS_OK) {
                qw_pdf_cff_gid_for_name(out_program->data, out_program->size,
                                        name, &gid);
            }
        } else {
            uint32_t unicode = code;
            if (qw_pdf_font_code_unicode(doc->document, font, code, &unicode) !=
                QW_STATUS_OK) {
                unicode = code;
            }
            gid = qw_pdf_glyph_gid_for_code(out_program->data,
                                            out_program->size, unicode);
            if (gid == 0u && unicode != code) {
                gid = qw_pdf_glyph_gid_for_code(out_program->data,
                                                out_program->size, code);
            }
        }
        glyphs[i].gid = gid;
        glyphs[i].advance = qw_pdf_view_scope_advance(doc->document, font, code);
    }
    *out_glyphs = glyphs;
    *out_count = count;
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_font_is_type0(const QwPdfViewDoc *doc, size_t page_index,
                                   const char *font_name, int *out_is_type0) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    const char *subtype;
    QwStatus status;

    if (out_is_type0 == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    subtype = qw_pdf_obj_name(doc->document,
                              qw_pdf_dict_get(doc->document, font, "Subtype"));
    *out_is_type0 = subtype != NULL && strcmp(subtype, "Type0") == 0;
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_font_cid_gid(const QwPdfViewDoc *doc, size_t page_index,
                                  const char *font_name, uint32_t cid,
                                  uint32_t *out_gid) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    QwPdfObj *child = NULL;
    QwPdfObj *descendants;
    QwPdfObj *map;
    QwStatus status;

    if (out_gid == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    descendants = qw_pdf_resolve(
        doc->document, qw_pdf_dict_get(doc->document, font, "DescendantFonts"));
    if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
        descendants->value.array.count > 0u) {
        child = qw_pdf_resolve(doc->document,
                               descendants->value.array.items[0]);
    }
    if (child == NULL || child->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    map = qw_pdf_resolve(doc->document,
                         qw_pdf_dict_get(doc->document, child, "CIDToGIDMap"));
    if (map != NULL && map->kind == QW_PDF_STREAM) {
        QwBuffer buffer;
        QwError error;
        qw_error_clear(&error);
        qw_buffer_init(&buffer);
        if (qw_pdf_stream_decode(doc->document, map, &buffer, &error) !=
            QW_STATUS_OK) {
            qw_buffer_free(&buffer);
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        if ((size_t)cid * 2u + 2u <= buffer.size) {
            *out_gid = ((uint32_t)buffer.data[(size_t)cid * 2u] << 8) |
                       buffer.data[(size_t)cid * 2u + 1u];
        } else {
            *out_gid = cid;
        }
        qw_buffer_free(&buffer);
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_OK;
    }
    *out_gid = cid;
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_OK;
}


QwStatus qw_pdf_view_soft_mask_in_scope(const QwPdfViewDoc *doc,
                                         const QwPdfViewScope *scope,
                                         const char *extgstate_name,
                                         QwPdfViewSoftMask *out_mask) {
    QwPdfObj *states;
    QwPdfObj *state = NULL;
    QwPdfObj *mask;
    QwPdfObj *stream;
    QwPdfObj *form_resources;
    QwBuffer buffer;
    QwError error;
    QwStatus status;
    size_t i;
    const char *subtype;
    states = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, scope->resources,
                                            "ExtGState"));
    if (states == NULL || states->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < states->value.dict.count; ++i) {
        if (strcmp(states->value.dict.entries[i].key, extgstate_name) == 0) {
            state = qw_pdf_resolve(doc->document,
                                   states->value.dict.entries[i].value);
            break;
        }
    }
    if (state == NULL || state->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    mask = qw_pdf_resolve(doc->document,
                          qw_pdf_dict_get(doc->document, state, "SMask"));
    if (mask == NULL || mask->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    stream = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, mask, "G"));
    if (stream == NULL || stream->kind != QW_PDF_STREAM) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    status = qw_pdf_stream_decode(doc->document, stream, &buffer, &error);
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return status;
    }
    form_resources = qw_pdf_resolve(
        doc->document,
        qw_pdf_dict_get(doc->document, stream, "Resources"));
    {
        QwPdfViewScope *child = NULL;
        if (qw_pdf_view_scope_alloc((QwPdfViewDoc *)doc, scope->parent,
                                    form_resources != NULL
                                                           ? form_resources
                                                           : scope->resources,
                                    &child) != QW_STATUS_OK) {
            qw_buffer_free(&buffer);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        scope = child;
    }
    {
        uint8_t *copy = (uint8_t *)qw_arena_alloc(
            doc->arena, buffer.size == 0u ? 1u : buffer.size, 1);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (buffer.size != 0u) {
            memcpy(copy, buffer.data, buffer.size);
        }
        memset(out_mask, 0, sizeof(*out_mask));
        out_mask->struct_size = sizeof(*out_mask);
        out_mask->content = copy;
        out_mask->size = buffer.size;
        out_mask->luminosity = 1;
        subtype = qw_pdf_obj_name(doc->document,
                                  qw_pdf_dict_get(doc->document, mask, "S"));
        if (subtype != NULL && strcmp(subtype, "Alpha") == 0) {
            out_mask->luminosity = 0;
        }
        {
            QwPdfObj *matrix = qw_pdf_resolve(
                doc->document,
                qw_pdf_dict_get(doc->document, stream, "Matrix"));
            if (matrix != NULL && matrix->kind == QW_PDF_ARRAY &&
                matrix->value.array.count >= 6u) {
                size_t m;
                for (m = 0u; m < 6u; ++m) {
                    out_mask->matrix[m] = qw_pdf_obj_number(
                        doc->document,
                        qw_pdf_array_get(doc->document, matrix, m), m == 0u || m == 3u ? 1.0 : 0.0);
                }
                out_mask->has_matrix = 1;
            }
        }
        out_mask->scope = (QwPdfViewScope *)scope;
    }
    qw_buffer_free(&buffer);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_soft_mask(const QwPdfViewDoc *doc, size_t page_index,
                               const char *extgstate_name,
                               QwPdfViewSoftMask *out_mask) {
    QwPdfViewScope *scope = NULL;
    QwStatus status;
    if (doc == NULL || doc->document == NULL || extgstate_name == NULL ||
        out_mask == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    status = qw_pdf_view_scope_page(doc, page_index, &scope);
    if (status != QW_STATUS_OK) {
        return status;
    }
    status = qw_pdf_view_soft_mask_in_scope(doc, scope, extgstate_name,
                                            out_mask);
    qw_pdf_view_scope_free(scope);
    return status;
}
QwStatus qw_pdf_view_font_glyph_name(const QwPdfViewDoc *doc,
                                     size_t page_index, const char *font_name,
                                     uint32_t code, char *out,
                                     size_t capacity) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    QwStatus status;

    if (out == NULL || capacity < 2u) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    status = qw_pdf_font_code_glyph_name(doc->document, font, code, out,
                                         capacity);
    qw_pdf_view_scope_free(scope);
    return status;
}

QwStatus qw_pdf_view_font_unicode(const QwPdfViewDoc *doc, size_t page_index,
                                  const char *font_name, uint32_t code,
                                  uint32_t *out_codepoint) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    QwStatus status;

    if (out_codepoint == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    status = qw_pdf_font_code_unicode(doc->document, font, code, out_codepoint);
    qw_pdf_view_scope_free(scope);
    return status;
}

QwStatus qw_pdf_view_font_advance(const QwPdfViewDoc *doc, size_t page_index,
                                  const char *font_name, uint32_t code,
                                  uint16_t *out_advance) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *font = NULL;
    QwPdfObj *target;
    const char *subtype;
    QwStatus status;

    if (out_advance == NULL || doc == NULL || doc->document == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    status = qw_pdf_view_font_lookup(doc, page_index, font_name, &scope,
                                     &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    target = font;
    subtype = qw_pdf_obj_name(doc->document,
                              qw_pdf_dict_get(doc->document, font, "Subtype"));
    if (subtype != NULL && strcmp(subtype, "Type0") == 0) {
        QwPdfObj *descendants = qw_pdf_resolve(
            doc->document,
            qw_pdf_dict_get(doc->document, font, "DescendantFonts"));
        QwPdfObj *child = NULL;
        if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
            descendants->value.array.count > 0u) {
            child = qw_pdf_resolve(doc->document,
                                   descendants->value.array.items[0]);
        }
        if (child == NULL || child->kind != QW_PDF_DICT) {
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        target = child;
    }
    if (subtype != NULL && strcmp(subtype, "Type0") == 0) {
        QwPdfObj *w_array = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, target, "W"));
        double default_width = qw_pdf_obj_number(
            doc->document, qw_pdf_dict_get(doc->document, target, "DW"), 1000.0);
        *out_advance = (uint16_t)default_width;
        if (w_array != NULL && w_array->kind == QW_PDF_ARRAY) {
            size_t i = 0u;
            while (i < w_array->value.array.count) {
                QwPdfObj *first_obj = qw_pdf_resolve(
                    doc->document, w_array->value.array.items[i]);
                double first = qw_pdf_obj_number(doc->document, first_obj, -1.0);
                QwPdfObj *next;
                if (first < 0.0 || i + 1u >= w_array->value.array.count) break;
                next = qw_pdf_resolve(doc->document,
                                      w_array->value.array.items[i + 1u]);
                if (next != NULL && next->kind == QW_PDF_ARRAY) {
                    if (code >= (uint32_t)first &&
                        code - (uint32_t)first < next->value.array.count) {
                        QwPdfObj *width = qw_pdf_resolve(
                            doc->document,
                            next->value.array.items[code - (uint32_t)first]);
                        double w = qw_pdf_obj_number(doc->document, width,
                                                     default_width);
                        *out_advance = (uint16_t)w;
                        qw_pdf_view_scope_free(scope);
                        return QW_STATUS_OK;
                    }
                    i += 2u;
                } else {
                    double last = qw_pdf_obj_number(doc->document, next, -1.0);
                    QwPdfObj *width_obj = i + 2u < w_array->value.array.count
                                              ? qw_pdf_resolve(
                                                    doc->document,
                                                    w_array->value.array
                                                        .items[i + 2u])
                                              : NULL;
                    double width = qw_pdf_obj_number(doc->document, width_obj,
                                                     default_width);
                    if (last >= first && code >= (uint32_t)first &&
                        code <= (uint32_t)last) {
                        *out_advance = (uint16_t)width;
                        qw_pdf_view_scope_free(scope);
                        return QW_STATUS_OK;
                    }
                    i += 3u;
                }
            }
        }
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_OK;
    }
    {
        QwPdfObj *widths = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, target, "Widths"));
        double first_char = qw_pdf_obj_number(
            doc->document, qw_pdf_dict_get(doc->document, target, "FirstChar"),
            -1.0);
        if (widths == NULL || widths->kind != QW_PDF_ARRAY || first_char < 0.0) {
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_ERR_UNSUPPORTED;
        }
        if (code >= (uint32_t)first_char &&
            code - (uint32_t)first_char < widths->value.array.count) {
            QwPdfObj *width = qw_pdf_resolve(
                doc->document, widths->value.array.items[code -
                                                         (uint32_t)first_char]);
            *out_advance = (uint16_t)qw_pdf_obj_number(doc->document, width,
                                                       0.0);
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_OK;
        }
    }
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_ERR_UNSUPPORTED;
}


static int qw_pdf_view_obj_in_array(QwPdfDocument *document, QwPdfObj *array,
                                    QwPdfObj *target) {
    size_t i;
    if (array == NULL || array->kind != QW_PDF_ARRAY || target == NULL) {
        return 0;
    }
    for (i = 0u; i < array->value.array.count; ++i) {
        QwPdfObj *item = qw_pdf_resolve(
            document, qw_pdf_array_get(document, array, i));
        if (item == target) {
            return 1;
        }
    }
    return 0;
}


static int qw_pdf_view_oc_off(QwPdfDocument *document, QwPdfObj *oc,
                              int *out_visible) {
    QwPdfObj *oc_properties;
    QwPdfObj *options;
    if (oc == NULL) {
        *out_visible = 1;
        return 1;
    }
    oc_properties = qw_pdf_resolve(
        document,
        qw_pdf_dict_get(document, document->root, "OCProperties"));
    options = oc_properties != NULL && oc_properties->kind == QW_PDF_DICT
                  ? qw_pdf_resolve(
                        document,
                        qw_pdf_dict_get(document, oc_properties, "D"))
                  : NULL;
    *out_visible = 1;
    if (options != NULL && options->kind == QW_PDF_DICT) {
        if (qw_pdf_view_obj_in_array(
                document,
                qw_pdf_resolve(document,
                               qw_pdf_dict_get(document, options, "OFF")),
                oc)) {
            *out_visible = 0;
        } else if (qw_pdf_view_obj_in_array(
                       document,
                       qw_pdf_resolve(document,
                                      qw_pdf_dict_get(document, options, "ON")),
                       oc)) {
            *out_visible = 1;
        }
    }
    return 1;
}

QwStatus qw_pdf_view_oc_visible_in_scope(const QwPdfViewDoc *doc,
                                         const QwPdfViewScope *scope,
                                         const char *property_name,
                                         int *out_visible) {
    QwPdfObj *properties;
    QwPdfObj *oc = NULL;
    QwPdfObj *oc_properties;
    QwPdfObj *default_config;
    size_t i;

    if (doc == NULL || scope == NULL || property_name == NULL ||
        out_visible == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    *out_visible = 1;
    properties = qw_pdf_resolve(
        doc->document,
        qw_pdf_dict_get(doc->document, scope->resources, "Properties"));
    if (properties == NULL || properties->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }
    for (i = 0u; i < properties->value.dict.count; ++i) {
        if (strcmp(properties->value.dict.entries[i].key, property_name) == 0) {
            oc = qw_pdf_resolve(doc->document,
                                properties->value.dict.entries[i].value);
            break;
        }
    }
    if (oc == NULL) {
        return QW_STATUS_OK;
    }
    if (oc->kind == QW_PDF_DICT) {
        QwPdfObj *members = qw_pdf_resolve(
            doc->document, qw_pdf_dict_get(doc->document, oc, "OCGs"));
        if (members != NULL && members->kind == QW_PDF_ARRAY) {
            /* OC MD: visible if any member is visible (default /Any). */
            int any_visible = 0;
            size_t m;
            for (m = 0u; m < members->value.array.count; ++m) {
                QwPdfObj *member = qw_pdf_resolve(
                    doc->document, qw_pdf_array_get(doc->document, members, m));
                int hidden = 0;
                oc_properties = qw_pdf_resolve(
                    doc->document,
                    qw_pdf_dict_get(doc->document, doc->document->root,
                                    "OCProperties"));
                default_config =
                    oc_properties != NULL
                        ? qw_pdf_resolve(
                              doc->document,
                              qw_pdf_dict_get(doc->document, oc_properties, "D"))
                        : NULL;
                if (default_config != NULL &&
                    default_config->kind == QW_PDF_DICT &&
                    qw_pdf_view_obj_in_array(
                        doc->document,
                        qw_pdf_resolve(doc->document,
                                       qw_pdf_dict_get(doc->document,
                                                       default_config, "OFF")),
                        member)) {
                    hidden = 1;
                }
                if (!hidden) {
                    any_visible = 1;
                }
            }
            *out_visible = any_visible;
            return QW_STATUS_OK;
        }
    }
    oc_properties = qw_pdf_resolve(
        doc->document,
        qw_pdf_dict_get(doc->document, doc->document->root, "OCProperties"));
    default_config = oc_properties != NULL && oc_properties->kind == QW_PDF_DICT
                         ? qw_pdf_resolve(
                               doc->document,
                               qw_pdf_dict_get(doc->document, oc_properties, "D"))
                         : NULL;
    if (default_config != NULL && default_config->kind == QW_PDF_DICT) {
        if (qw_pdf_view_obj_in_array(
                doc->document,
                qw_pdf_resolve(doc->document,
                               qw_pdf_dict_get(doc->document, default_config,
                                               "OFF")),
                oc)) {
            *out_visible = 0;
        } else if (qw_pdf_view_obj_in_array(
                       doc->document,
                       qw_pdf_resolve(doc->document,
                                      qw_pdf_dict_get(doc->document,
                                                      default_config, "ON")),
                       oc)) {
            *out_visible = 1;
        }
    }
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_extgstate_in_scope(const QwPdfViewDoc *doc,
                                        const QwPdfViewScope *scope,
                                        const char *name,
                                        QwPdfViewExtGState *out_state) {
    QwPdfObj *resources;
    QwPdfObj *states;
    QwPdfObj *state = NULL;
    size_t i;

    if (doc == NULL || doc->document == NULL || scope == NULL ||
        name == NULL || out_state == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    if (scope->doc != doc) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    resources = scope->resources;
    if (resources == NULL || resources->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    states = qw_pdf_resolve(doc->document,
                            qw_pdf_dict_get(doc->document, resources,
                                            "ExtGState"));
    if (states == NULL || states->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < states->value.dict.count; ++i) {
        if (strcmp(states->value.dict.entries[i].key, name) == 0) {
            state = qw_pdf_resolve(doc->document,
                                   states->value.dict.entries[i].value);
            break;
        }
    }
    if (state == NULL || state->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    memset(out_state, 0, sizeof(*out_state));
    out_state->struct_size = sizeof(*out_state);
    out_state->fill_alpha = qw_pdf_obj_number(
        doc->document, qw_pdf_dict_get(doc->document, state, "ca"), 1.0);
    out_state->stroke_alpha = qw_pdf_obj_number(
        doc->document, qw_pdf_dict_get(doc->document, state, "CA"), 1.0);
    if (out_state->fill_alpha < 0.0) out_state->fill_alpha = 0.0;
    if (out_state->fill_alpha > 1.0) out_state->fill_alpha = 1.0;
    if (out_state->stroke_alpha < 0.0) out_state->stroke_alpha = 0.0;
    if (out_state->stroke_alpha > 1.0) out_state->stroke_alpha = 1.0;
    {
        const char *blend = qw_pdf_obj_name(
            doc->document, qw_pdf_dict_get(doc->document, state, "BM"));
        if (blend == NULL) {
            blend = "Normal";
        }
        {
            size_t length = strlen(blend);
            if (length >= sizeof(out_state->blend_mode)) {
                length = sizeof(out_state->blend_mode) - 1u;
            }
            memcpy(out_state->blend_mode, blend, length);
            out_state->blend_mode[length] = '\0';
        }
    }
    out_state->has_soft_mask =
        qw_pdf_dict_get(doc->document, state, "SMask") != NULL;
    return QW_STATUS_OK;
}



static QwStatus qw_pdf_view_font_lookup(const QwPdfViewDoc *doc,
                                        size_t page_index, const char *name,
                                        QwPdfViewScope **out_scope,
                                        QwPdfObj **out_font) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *fonts;
    QwPdfObj *font = NULL;
    QwStatus status;
    size_t i;

    *out_scope = NULL;
    *out_font = NULL;
    if (doc == NULL || doc->document == NULL || name == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    status = qw_pdf_view_scope_page(doc, page_index, &scope);
    if (status != QW_STATUS_OK) {
        return status;
    }
    fonts = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, scope->resources,
                                           "Font"));
    if (fonts == NULL || fonts->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < fonts->value.dict.count; ++i) {
        QwPdfObj *candidate = qw_pdf_resolve(
            doc->document, fonts->value.dict.entries[i].value);
        const char *base;
        if (strcmp(fonts->value.dict.entries[i].key, name) == 0) {
            font = candidate;
            break;
        }
        base = candidate != NULL && candidate->kind == QW_PDF_DICT
                   ? qw_pdf_obj_name(
                         doc->document,
                         qw_pdf_dict_get(doc->document, candidate, "BaseFont"))
                   : NULL;
        if (base != NULL && strcmp(base, name) == 0) {
            font = candidate;
            break;
        }
    }
    if (font == NULL || font->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    *out_scope = scope;
    *out_font = font;
    return QW_STATUS_OK;
}


static QwStatus qw_pdf_view_scope_font(const QwPdfViewDoc *doc,
                                       const QwPdfViewScope *scope,
                                       const char *name, QwPdfObj **out_font) {
    QwPdfObj *fonts;
    size_t i;

    *out_font = NULL;
    if (doc == NULL || scope == NULL || name == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    fonts = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, scope->resources,
                                           "Font"));
    if (fonts == NULL || fonts->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < fonts->value.dict.count; ++i) {
        QwPdfObj *candidate = qw_pdf_resolve(
            doc->document, fonts->value.dict.entries[i].value);
        const char *base;
        if (strcmp(fonts->value.dict.entries[i].key, name) == 0) {
            *out_font = candidate;
            return candidate != NULL && candidate->kind == QW_PDF_DICT
                       ? QW_STATUS_OK
                       : QW_STATUS_ERR_UNSUPPORTED;
        }
        base = candidate != NULL && candidate->kind == QW_PDF_DICT
                   ? qw_pdf_obj_name(
                         doc->document,
                         qw_pdf_dict_get(doc->document, candidate, "BaseFont"))
                   : NULL;
        if (base != NULL && strcmp(base, name) == 0) {
            *out_font = candidate;
            return QW_STATUS_OK;
        }
    }
    return QW_STATUS_ERR_UNSUPPORTED;
}

QwStatus qw_pdf_view_font_program_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *name,
    QwPdfViewFontProgram *out_program) {
    QwPdfObj *font = NULL;
    QwPdfObj *descriptor;
    QwPdfObj *stream = NULL;
    QwBuffer buffer;
    QwError error;
    QwStatus status;
    size_t i;
    const char *key;
    int is_cff = 0;

    if (doc == NULL || doc->document == NULL || out_program == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    status = qw_pdf_view_scope_font(doc, scope, name, &font);
    if (status != QW_STATUS_OK) {
        return status;
    }
    descriptor = qw_pdf_resolve(
        doc->document, qw_pdf_dict_get(doc->document, font, "FontDescriptor"));
    if (descriptor == NULL || descriptor->kind != QW_PDF_DICT) {
        QwPdfObj *descendants = qw_pdf_resolve(
            doc->document,
            qw_pdf_dict_get(doc->document, font, "DescendantFonts"));
        if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
            descendants->value.array.count > 0u) {
            QwPdfObj *child = qw_pdf_resolve(
                doc->document, descendants->value.array.items[0]);
            if (child != NULL && child->kind == QW_PDF_DICT) {
                descriptor = qw_pdf_resolve(
                    doc->document,
                    qw_pdf_dict_get(doc->document, child, "FontDescriptor"));
            }
        }
    }
    if (descriptor == NULL || descriptor->kind != QW_PDF_DICT) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < 3u; ++i) {
        key = i == 0u ? "FontFile2" : (i == 1u ? "FontFile3" : "FontFile");
        stream = qw_pdf_resolve(doc->document,
                                qw_pdf_dict_get(doc->document, descriptor, key));
        if (stream != NULL && stream->kind == QW_PDF_STREAM) {
            is_cff = i == 1u ? 1 : 0;
            break;
        }
        stream = NULL;
    }
    if (stream == NULL) {
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    status = qw_pdf_stream_decode(doc->document, stream, &buffer, &error);
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        return status;
    }
    {
        uint8_t *copy = (uint8_t *)qw_arena_alloc(
            doc->arena, buffer.size == 0u ? 1u : buffer.size, 1);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (buffer.size != 0u) {
            memcpy(copy, buffer.data, buffer.size);
        }
        memset(out_program, 0, sizeof(*out_program));
        out_program->struct_size = sizeof(*out_program);
        out_program->data = copy;
        out_program->size = buffer.size;
        out_program->is_cff = is_cff;
        out_program->units_per_em =
            is_cff ? 0u : qw_pdf_glyph_units_per_em(copy, buffer.size);
    }
    qw_buffer_free(&buffer);
    return QW_STATUS_OK;
}

QwStatus qw_pdf_view_font_program(const QwPdfViewDoc *doc, size_t page_index,
                                  const char *font_name,
                                  QwPdfViewFontProgram *out_program) {
    QwPdfViewScope *scope = NULL;
    QwPdfObj *fonts;
    QwPdfObj *font = NULL;
    QwPdfObj *descriptor;
    QwPdfObj *stream = NULL;
    QwBuffer buffer;
    QwError error;
    QwStatus status;
    size_t i;
    const char *key;
    int is_cff = 0;

    if (doc == NULL || doc->document == NULL || font_name == NULL ||
        out_program == NULL) {
        return QW_STATUS_ERR_INVALID_ARGUMENT;
    }
    if (doc->lock != QW_PDF_VIEW_UNLOCKED) {
        return QW_STATUS_ERR_SECURITY;
    }
    status = qw_pdf_view_scope_page(doc, page_index, &scope);
    if (status != QW_STATUS_OK) {
        return status;
    }
    fonts = qw_pdf_resolve(doc->document,
                           qw_pdf_dict_get(doc->document, scope->resources,
                                           "Font"));
    if (fonts == NULL || fonts->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < fonts->value.dict.count; ++i) {
        QwPdfObj *candidate = qw_pdf_resolve(
            doc->document, fonts->value.dict.entries[i].value);
        const char *base;
        if (strcmp(fonts->value.dict.entries[i].key, font_name) == 0) {
            font = candidate;
            break;
        }
        base = candidate != NULL && candidate->kind == QW_PDF_DICT
                   ? qw_pdf_obj_name(
                         doc->document,
                         qw_pdf_dict_get(doc->document, candidate, "BaseFont"))
                   : NULL;
        if (base != NULL && strcmp(base, font_name) == 0) {
            font = candidate;
            break;
        }
    }
    if (font == NULL || font->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    descriptor = qw_pdf_resolve(
        doc->document, qw_pdf_dict_get(doc->document, font, "FontDescriptor"));
    if (descriptor == NULL || descriptor->kind != QW_PDF_DICT) {
        QwPdfObj *descendants = qw_pdf_resolve(
            doc->document,
            qw_pdf_dict_get(doc->document, font, "DescendantFonts"));
        if (descendants != NULL && descendants->kind == QW_PDF_ARRAY &&
            descendants->value.array.count > 0u) {
            QwPdfObj *child = qw_pdf_resolve(
                doc->document, descendants->value.array.items[0]);
            if (child != NULL && child->kind == QW_PDF_DICT) {
                descriptor = qw_pdf_resolve(
                    doc->document,
                    qw_pdf_dict_get(doc->document, child, "FontDescriptor"));
            }
        }
    }
    if (descriptor == NULL || descriptor->kind != QW_PDF_DICT) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    for (i = 0u; i < 3u; ++i) {
        key = i == 0u ? "FontFile2" : (i == 1u ? "FontFile3" : "FontFile");
        stream = qw_pdf_resolve(doc->document,
                                qw_pdf_dict_get(doc->document, descriptor, key));
        if (stream != NULL && stream->kind == QW_PDF_STREAM) {
            is_cff = i == 1u ? 1 : 0;
            break;
        }
        stream = NULL;
    }
    if (stream == NULL) {
        qw_pdf_view_scope_free(scope);
        return QW_STATUS_ERR_UNSUPPORTED;
    }
    qw_error_clear(&error);
    qw_buffer_init(&buffer);
    status = qw_pdf_stream_decode(doc->document, stream, &buffer, &error);
    if (status != QW_STATUS_OK) {
        qw_buffer_free(&buffer);
        qw_pdf_view_scope_free(scope);
        return status;
    }
    {
        uint8_t *copy = (uint8_t *)qw_arena_alloc(
            doc->arena, buffer.size == 0u ? 1u : buffer.size, 1);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
            qw_pdf_view_scope_free(scope);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        if (buffer.size != 0u) {
            memcpy(copy, buffer.data, buffer.size);
        }
        memset(out_program, 0, sizeof(*out_program));
        out_program->struct_size = sizeof(*out_program);
        out_program->data = copy;
        out_program->size = buffer.size;
        out_program->is_cff = is_cff;
        out_program->units_per_em =
            is_cff ? 0u : qw_pdf_glyph_units_per_em(copy, buffer.size);
    }
    qw_buffer_free(&buffer);
    qw_pdf_view_scope_free(scope);
    return QW_STATUS_OK;
}

QwPdfViewAction qw_pdf_view_status_action(QwStatus status) {
    switch (status) {
    case QW_STATUS_OK:
        return QW_PDF_VIEW_ACTION_NONE;
    case QW_STATUS_ERR_INVALID_ARGUMENT:
    case QW_STATUS_ERR_UNSUPPORTED:
    case QW_STATUS_ERR_EMPTY:
    case QW_STATUS_ERR_EXTERNAL_DECODER_REQUIRED:
    case QW_STATUS_ERR_RESOURCE_LIMIT:
        return QW_PDF_VIEW_ACTION_REJECT;
    case QW_STATUS_ERR_OUT_OF_MEMORY:
    case QW_STATUS_ERR_IO:
    case QW_STATUS_ERR_CANCELLED:
        return QW_PDF_VIEW_ACTION_RETRY;
    case QW_STATUS_ERR_FORMAT:
    case QW_STATUS_ERR_DECODE:
        return QW_PDF_VIEW_ACTION_REPAIR;
    case QW_STATUS_ERR_SECURITY:
        return QW_PDF_VIEW_ACTION_PROMPT_PASSWORD;
    case QW_STATUS_ERR_INTERNAL:
    default:
        return QW_PDF_VIEW_ACTION_FAIL;
    }
}

QwPdfViewAction qw_pdf_view_error_action(const QwError *error) {
    if (error == NULL) {
        return QW_PDF_VIEW_ACTION_NONE;
    }
    if (error->status == QW_STATUS_OK) {
        return QW_PDF_VIEW_ACTION_NONE;
    }
    if (strcmp(error->code, "pdf/wrong_password") == 0 ||
        strcmp(error->code, "pdf/encrypted") == 0) {
        return QW_PDF_VIEW_ACTION_PROMPT_PASSWORD;
    }
    return qw_pdf_view_status_action(error->status);
}

uint32_t qw_pdf_view_abi_version(void) {
    return QUIREWISE_PDF_VIEW_ABI_VERSION;
}
