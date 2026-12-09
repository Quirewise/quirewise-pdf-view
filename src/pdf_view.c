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
    }
    free(runs);
}

QwStatus qw_pdf_view_page_text(const QwPdfViewDoc *doc, size_t index,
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
        QwPdfViewRun *runs =
            (QwPdfViewRun *)calloc(page_text.run_count, sizeof(QwPdfViewRun));
        size_t i;
        double line_y0 = 0.0;
        double line_y1 = 0.0;
        size_t line_id = 0u;
        int have_line = 0;

        if (runs == NULL) {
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
            run->is_image = source->is_image;
            run->image_width = source->image_width;
            run->image_height = source->image_height;
            run->text = qw_pdf_view_strdup(source->text);
            run->font_name = qw_pdf_view_strdup(source->font_name);
            run->image_media_type =
                qw_pdf_view_strdup(source->image_media_type);
            if ((source->text != NULL && run->text == NULL) ||
                (source->font_name != NULL && run->font_name == NULL) ||
                (source->image_media_type != NULL &&
                 run->image_media_type == NULL)) {
                qw_pdf_view_free_runs(runs, page_text.run_count);
                qw_arena_destroy(arena);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }

            /* Visual-line grouping: a run joins the current line while its
             * vertical span overlaps the line's span by more than half of the
             * shorter height. */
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
        out_text->runs = runs;
        out_text->run_count = page_text.run_count;
    }
    qw_arena_destroy(arena);
    return status;
}

void qw_pdf_view_page_text_free(QwPdfViewPageText *text) {
    if (text == NULL) {
        return;
    }
    qw_pdf_view_free_runs(text->runs, text->run_count);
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

QwStatus qw_pdf_view_page_images(const QwPdfViewDoc *doc, size_t index,
                                 QwPdfViewPageImages *out_images) {
    const QwPdfPage *page;
    QwPdfObj *resources;
    QwPdfObj *xobjects;
    QwPdfViewImage *items = NULL;
    size_t capacity = 0u;
    size_t count = 0u;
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
    xobjects = qw_pdf_dict_get(doc->document, resources, "XObject");
    xobjects = qw_pdf_resolve(doc->document, xobjects);
    if (xobjects == NULL || xobjects->kind != QW_PDF_DICT) {
        return QW_STATUS_OK;
    }

    for (i = 0u; i < xobjects->value.dict.count; ++i) {
        QwPdfDictEntry *entry = &xobjects->value.dict.entries[i];
        QwPdfObj *stream = qw_pdf_resolve(doc->document, entry->value);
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

        if (stream == NULL || stream->kind != QW_PDF_STREAM) {
            continue;
        }
        subtype = qw_pdf_stream_dict_get(doc->document, stream, "Subtype");
        subtype_name = qw_pdf_obj_name(doc->document, subtype);
        if (subtype_name == NULL || strcmp(subtype_name, "Image") != 0) {
            continue;
        }

        filter_object = qw_pdf_stream_dict_get(doc->document, stream, "Filter");
        filter_count = qw_pdf_view_filter_count(doc->document, filter_object);
        for (size_t f = 0u; f < filter_count; ++f) {
            const char *name = qw_pdf_obj_name(
                doc->document,
                qw_pdf_view_filter_at(doc->document, filter_object, f));
            if (qw_pdf_view_is_image_codec(name)) {
                codec = qw_pdf_view_image_media_type(name);
                codec_index = f;
                break;
            }
        }
        general_filters = codec != NULL ? codec_index : filter_count;

        qw_error_clear(&error);
        qw_buffer_init(&buffer);
        if (codec != NULL && general_filters == 0u) {
            payload = qw_pdf_stream_raw(doc->document, stream, &payload_size);
            if (payload == NULL) {
                payload_size = 0u;
            }
            status = QW_STATUS_OK;
        } else if (codec != NULL) {
            status = qw_pdf_stream_decode_partial(
                doc->document, stream, general_filters, &buffer, &error);
            payload = buffer.data;
            payload_size = buffer.size;
        } else {
            status = qw_pdf_stream_decode(doc->document, stream, &buffer,
                                          &error);
            payload = buffer.data;
            payload_size = buffer.size;
        }
        if (status != QW_STATUS_OK) {
            qw_buffer_free(&buffer);
            qw_pdf_view_images_free_items(items, count);
            return status;
        }
        if (payload_size == 0u || payload == NULL) {
            qw_buffer_free(&buffer);
            continue;
        }
        if (count == capacity) {
            size_t next = capacity == 0u ? 4u : capacity * 2u;
            QwPdfViewImage *grown =
                (QwPdfViewImage *)realloc(items, next * sizeof(*items));
            if (grown == NULL) {
                qw_buffer_free(&buffer);
                qw_pdf_view_images_free_items(items, count);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
            items = grown;
            capacity = next;
        }
        copy = (uint8_t *)malloc(payload_size);
        if (copy == NULL) {
            qw_buffer_free(&buffer);
            qw_pdf_view_images_free_items(items, count);
            return QW_STATUS_ERR_OUT_OF_MEMORY;
        }
        memcpy(copy, payload, payload_size);
        {
            QwPdfViewImage *image = &items[count];
            memset(image, 0, sizeof(*image));
            image->name = qw_pdf_view_strdup(entry->key);
            image->media_type = qw_pdf_view_strdup(
                codec != NULL ? codec : "application/octet-stream");
            image->is_encoded = codec != NULL ? 1 : 0;
            width_object =
                qw_pdf_stream_dict_get(doc->document, stream, "Width");
            height_object =
                qw_pdf_stream_dict_get(doc->document, stream, "Height");
            bits_object =
                qw_pdf_stream_dict_get(doc->document, stream, "BitsPerComponent");
            color_object =
                qw_pdf_stream_dict_get(doc->document, stream, "ColorSpace");
            image->width = (uint32_t)qw_pdf_obj_int(doc->document, width_object,
                                                    0);
            image->height = (uint32_t)qw_pdf_obj_int(doc->document,
                                                     height_object, 0);
            image->bits_per_component =
                (int)qw_pdf_obj_int(doc->document, bits_object, 8);
            color_object = qw_pdf_resolve(doc->document, color_object);
            if (color_object != NULL && color_object->kind == QW_PDF_ARRAY) {
                color_object = qw_pdf_array_get(doc->document, color_object, 0u);
            }
            color_name = qw_pdf_obj_name(doc->document, color_object);
            if (color_name != NULL) {
                if (strcmp(color_name, "DeviceGray") == 0 ||
                    strcmp(color_name, "CalGray") == 0) {
                    image->color_components = 1;
                } else if (strcmp(color_name, "DeviceRGB") == 0 ||
                           strcmp(color_name, "CalRGB") == 0) {
                    image->color_components = 3;
                } else if (strcmp(color_name, "DeviceCMYK") == 0) {
                    image->color_components = 4;
                }
            }
            if (image->name == NULL || image->media_type == NULL) {
                free(copy);
                qw_buffer_free(&buffer);
                qw_pdf_view_images_free_items(items, count);
                return QW_STATUS_ERR_OUT_OF_MEMORY;
            }
            image->data = copy;
            image->size = payload_size;
            ++count;
        }
        qw_buffer_free(&buffer);
    }
    out_images->items = items;
    out_images->count = count;
    return QW_STATUS_OK;
}

void qw_pdf_view_page_images_free(QwPdfViewPageImages *images) {
    if (images == NULL) {
        return;
    }
    qw_pdf_view_images_free_items(images->items, images->count);
    memset(images, 0, sizeof(*images));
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
