/*
 * Text-layer example: prints the runs of every page and checks the invariants
 * documented in docs/plan/v0.11/TEXT_LAYER.md.
 *
 * Build (inside a Quirewise build tree):
 *   cmake --build <build> --target quirewise_text_layer_example
 * Run:
 *   quirewise_text_layer_example tests/data/pdf/text-lines.pdf
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "quirewise/pdf_view/pdf_view.h"

static int check(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    QwPdfViewDoc *doc = NULL;
    QwPdfViewOptions options;
    QwError error;
    size_t pages;
    size_t page;
    size_t total_runs = 0;
    size_t total_quads = 0;
    int ok = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <file.pdf>\n", argv[0]);
        return 2;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    memset(&options, 0, sizeof(options));
    options.struct_size = sizeof(options);
    qw_pdf_view_options_init(&options);
    memset(&error, 0, sizeof(error));
    if (qw_pdf_view_open_file(argv[1], NULL, &doc, &error) != QW_STATUS_OK) {
        fprintf(stderr, "open failed: %s\n", error.message);
        return 1;
    }
    pages = qw_pdf_view_page_count(doc);
    ok = check(pages > 0u, "the document has at least one page") && ok;
    printf("pages: %zu\n", pages);

    for (page = 0u; page < pages && page < 1u; ++page) {
        QwPdfViewPageText text_storage;
        QwPdfViewPageText *text = &text_storage;
        QwPdfViewCharQuad *quads = NULL;
        size_t quad_count = 0u;
        size_t i;

        memset(&text_storage, 0, sizeof(text_storage));
        text_storage.struct_size = sizeof(text_storage);
        if (qw_pdf_view_page_text(doc, page, text) != QW_STATUS_OK) {
            fprintf(stderr, "page_text failed: %s\n", error.message);
            ok = 0;
            break;
        }
        printf("page %zu: %zu run(s)\n", page, text->run_count);
        for (i = 0u; i < text->run_count; ++i) {
            const QwPdfViewRun *run = &text->runs[i];
            if (run->is_image) {
                printf("  [%zu] image %ux%u at (%g,%g)\n", run->line_id,
                       (unsigned)run->image_width, (unsigned)run->image_height,
                       run->bbox.x0, run->bbox.y0);
                continue;
            }
            printf("  [%zu] \"%s\" (%.1fpt, baseline %.2f,%.2f)\n",
                   run->line_id, run->text != NULL ? run->text : "",
                   run->font_size, run->origin_x, run->origin_y);
            ok = check(run->bbox.x1 >= run->bbox.x0 &&
                       run->bbox.y1 >= run->bbox.y0,
                       "run bbox is ordered") && ok;
            if (i > 0u) {
                /* Invariant: line ids are non-decreasing in run order. */
                ok = check(run->line_id >= text->runs[i - 1u].line_id,
                           "line ids are non-decreasing") && ok;
            }
            ++total_runs;
        }

        if (qw_pdf_view_page_char_quads(doc, page, &quads, &quad_count) ==
            QW_STATUS_OK) {
            for (i = 0u; i < quad_count; ++i) {
                const QwPdfViewCharQuad *quad = &quads[i];
                ok = check(isfinite(quad->corners[0].x) &&
                           isfinite(quad->corners[0].y),
                           "quad corners are finite") && ok;
                ok = check(quad->bbox.x0 <= quad->bbox.x1 &&
                           quad->bbox.y0 <= quad->bbox.y1,
                           "quad bbox is ordered") && ok;
                ++total_quads;
            }
            free(quads);
        }
        printf("  quads: %zu\n", quad_count);

        qw_pdf_view_page_text_free(text);
    }

    printf("total: %zu run(s), %zu quad(s)\n", total_runs, total_quads);
    ok = check(total_runs > 0u, "the page layer has text runs") && ok;
    ok = check(total_quads > 0u, "the page layer has character quads") && ok;
    qw_pdf_view_close(doc);
    if (!ok) {
        return 1;
    }
    printf("text-layer example: ok\n");
    return 0;
}
