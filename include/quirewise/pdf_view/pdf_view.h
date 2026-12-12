#ifndef QUIREWISE_PDF_VIEW_PDF_VIEW_H
#define QUIREWISE_PDF_VIEW_PDF_VIEW_H

/*
 * Quirewise::PdfView - the application-facing PDF handle layer.
 *
 * This package does not render. It exposes a stable handle over the PDF parser:
 * document lifetime, page geometry, encryption state and the error contract that
 * an embedder needs to drive a viewer or a renderer built on top of it.
 *
 * Threading: a document is immutable after open; a handle is not thread safe.
 * Use one handle per thread.
 *
 * Binary transport: every buffer here is a C pointer and a length. There is no
 * JSON or base64 step.
 */

#include "quirewise/core/core.h"
#include "quirewise/types/status.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bumped only for ABI-incompatible changes to the declarations below. */
#define QUIREWISE_PDF_VIEW_ABI_VERSION 33u

/* Encryption state of an opened document (R7: three states, no ambiguity). */
typedef enum QwPdfViewLockState {
    QW_PDF_VIEW_UNLOCKED = 0,
    QW_PDF_VIEW_LOCKED = 1,        /* encrypted, no usable password yet */
    QW_PDF_VIEW_WRONG_PASSWORD = 2 /* the last unlock attempt was rejected */
} QwPdfViewLockState;

/* A page boundary in default user space (points, before /UserUnit scaling). */
typedef struct QwPdfViewBox {
    double x0;
    double y0;
    double x1;
    double y1;
} QwPdfViewBox;

typedef struct QwPdfViewOptions {
    size_t struct_size;      /* sizeof(QwPdfViewOptions) */
    const char *password;    /* NULL when the document is not encrypted */
    int repair_level;        /* 0 (none), 1 (xref rebuild), 2 (salvage) */
    QwLimits limits;         /* zero fields take the frozen defaults */
} QwPdfViewOptions;

/* Geometry of one page. Width/height are the rotated CropBox size in points. */
typedef struct QwPdfViewPageInfo {
    size_t struct_size;      /* sizeof(QwPdfViewPageInfo) */
    size_t index;            /* 0-based */
    QwPdfViewBox media_box;
    QwPdfViewBox crop_box;   /* equals media_box when the page has no CropBox */
    int has_crop_box;
    int rotation;            /* normalized to 0, 90, 180 or 270 */
    double width;            /* CropBox width after rotation */
    double height;           /* CropBox height after rotation */
    double user_unit;        /* /UserUnit, 1.0 by default */
} QwPdfViewPageInfo;

/* Opaque document handle. */
typedef struct QwPdfViewDoc QwPdfViewDoc;

/* One positioned run on a page: text or an image placeholder. */
typedef struct QwPdfViewRun {
    QwPdfViewBox bbox;        /* default user space, points, y grows upward */
    const char *text;         /* UTF-8, owned by the page text snapshot */
    const char *font_name;    /* may be NULL */
    double font_size;         /* points */
    uint32_t color;           /* 0xAARRGGBB, 0 = default (black) */
    size_t line_id;           /* runs sharing a visual line share this id */
    int is_image;
    const char *image_media_type; /* e.g. "image/png", may be NULL */
    uint32_t image_width;
    uint32_t image_height;
    const uint8_t *image_data;    /* image placeholder payload, may be NULL */
    size_t image_size;
    /* Text layout (text runs): baseline origin and text-space linear part. */
    double origin_x;
    double origin_y;
    double tm_a, tm_b, tm_c, tm_d;
} QwPdfViewRun;

typedef struct QwPdfViewPoint {
    double x;
    double y;
} QwPdfViewPoint;

/* One character quad of the page text layer (R5). `corners` follow the text
 * baseline (origin, advance, advance+up, up), so rotated text keeps a true
 * quadrilateral; `bbox` is the axis-aligned envelope. */
typedef struct QwPdfViewCharQuad {
    QwPdfViewBox bbox;      /* axis-aligned envelope, default user space */
    size_t line_id;         /* visual line id shared with text runs */
    uint32_t code;          /* source character code (UTF-8 decoded) */
    QwPdfViewPoint corners[4];
} QwPdfViewCharQuad;

/* Collects the character quads of page `index`. The caller owns the array and
 * releases it with free(). */
QW_API QwStatus qw_pdf_view_page_char_quads(const QwPdfViewDoc *doc,
                                            size_t page_index,
                                            QwPdfViewCharQuad **out_quads,
                                            size_t *out_count);

/* Snapshot of one page's runs. Release with qw_pdf_view_page_text_free(). */
typedef struct QwPdfViewPageText {
    size_t struct_size;       /* sizeof(QwPdfViewPageText) */
    QwPdfViewRun *runs;       /* malloc-owned */
    size_t run_count;
    /* internal bookkeeping: bytes charged to the owning handle budget */
    size_t reserved;
    QwPdfViewDoc *owner;
} QwPdfViewPageText;

/* One image XObject on a page. */
typedef struct QwPdfViewImage {
    const char *name;          /* XObject name, e.g. "Im0" */
    const char *media_type;    /* "image/jpeg", "image/jp2", "image/ccitt",
                                * "image/jbig2", or "application/octet-stream"
                                * for decoded raw samples */
    uint32_t width;
    uint32_t height;
    int bits_per_component;
    int color_components;      /* 1/3/4 when known, 0 otherwise */
    int is_encoded;            /* payload is still in the image codec stream */
    const uint8_t *data;       /* malloc-owned */
    size_t size;
    /* /SMask soft mask, decoded to one byte per pixel (may be NULL). */
    const uint8_t *mask;
    size_t mask_size;
    uint32_t mask_width;
    uint32_t mask_height;
    int has_decode;            /* /Decode present (2 or 6 values) */
    double decode[6];
    int visible;               /* /OC visibility (1 when absent) */
} QwPdfViewImage;

typedef struct QwPdfViewPageImages {
    size_t struct_size;        /* sizeof(QwPdfViewPageImages) */
    QwPdfViewImage *items;     /* malloc-owned */
    size_t count;
    /* internal bookkeeping: bytes charged to the owning handle budget */
    size_t reserved;
    QwPdfViewDoc *owner;
} QwPdfViewPageImages;

/* One font resource of a page (R4). */
typedef struct QwPdfViewFont {
    const char *name;          /* /BaseFont, may be NULL */
    const char *subtype;       /* /Subtype: Type0, TrueType, Type1, Type3 ... */
    int embedded;              /* a FontFile/FontFile2/FontFile3 is present */
    int glyph_count;           /* best effort: /W entries or simple char range */
    QwPdfViewBox bbox;         /* /FontBBox, zeroes when absent */
    double ascent;             /* /Ascent in em units (value / 1000) */
    double descent;            /* /Descent in em units */
} QwPdfViewFont;

typedef struct QwPdfViewPageFonts {
    size_t struct_size;        /* sizeof(QwPdfViewPageFonts) */
    QwPdfViewFont *items;      /* malloc-owned */
    size_t count;
    /* internal bookkeeping: bytes charged to the owning handle budget */
    size_t reserved;
    QwPdfViewDoc *owner;
} QwPdfViewPageFonts;

/* A plain affine matrix (a b c d e f) in PDF order. */
typedef struct QwPdfViewMatrix {
    double a;
    double b;
    double c;
    double d;
    double e;
    double f;
} QwPdfViewMatrix;

/* One Form XObject resource of a page. */
typedef struct QwPdfViewForm {
    const char *name;        /* XObject name, e.g. "Fm0" */
    const uint8_t *content;  /* borrowed decoded content, valid until close */
    size_t content_size;
    QwPdfViewMatrix matrix;  /* /Matrix, identity when absent */
    int has_matrix;
    QwPdfViewBox bbox;       /* /BBox, zeroes when absent */
    int has_group;           /* /Group present */
    int group_isolated;      /* /I */
    int group_knockout;      /* /K */
    int visible;             /* /OC visibility (1 when absent) */
} QwPdfViewForm;

typedef struct QwPdfViewPageForms {
    size_t struct_size;      /* sizeof(QwPdfViewPageForms) */
    QwPdfViewForm *items;    /* malloc-owned */
    size_t count;
    /* internal bookkeeping: bytes charged to the owning handle budget */
    size_t reserved;
    QwPdfViewDoc *owner;
} QwPdfViewPageForms;

/*
 * Enumerates the Form XObjects of page `index` with their filters-decoded
 * content (borrowed from the handle, valid until close), /Matrix and /BBox.
 * Release the snapshot with qw_pdf_view_page_forms_free().
 */
QW_API QwStatus qw_pdf_view_page_forms(const QwPdfViewDoc *doc, size_t index,
                                       QwPdfViewPageForms *out_forms);

/* Releases a form snapshot. Resets the struct; NULL is accepted. */
QW_API void qw_pdf_view_page_forms_free(QwPdfViewPageForms *forms);

/*
 * Resource scopes. A scope wraps the /Resources dictionary that font and image
 * names resolve against: the page itself, a Form XObject (searched inside the
 * parent scope), or an annotation appearance. Scopes form a chain and stay
 * valid until qw_pdf_view_scope_free(); they belong to the document handle.
 *
 * Pass NULL to the *_in_scope entry points to mean the page scope.
 */
typedef struct QwPdfViewScope QwPdfViewScope;

QW_API QwStatus qw_pdf_view_scope_page(const QwPdfViewDoc *doc, size_t index,
                                       QwPdfViewScope **out_scope);

QW_API QwStatus qw_pdf_view_scope_form(const QwPdfViewDoc *doc, size_t index,
                                       const QwPdfViewScope *parent,
                                       const char *form_name,
                                       QwPdfViewScope **out_scope);

QW_API QwStatus qw_pdf_view_scope_annotation(
    const QwPdfViewDoc *doc, size_t index, const QwPdfViewScope *parent,
    size_t annotation_index, QwPdfViewScope **out_scope);

/* Releases one scope; parent scopes are not affected. NULL is accepted. */
QW_API void qw_pdf_view_scope_free(QwPdfViewScope *scope);

/* Measured advance against the scope's fonts (ERR_UNSUPPORTED if unresolved). */
QW_API QwStatus qw_pdf_view_text_width_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope,
    const char *font_name, double font_size, const uint8_t *bytes,
    size_t length, double *out_width);

/* Extracts one image XObject from the scope's /XObject dictionary. */
QW_API QwStatus qw_pdf_view_image_in_scope(const QwPdfViewDoc *doc,
                                           const QwPdfViewScope *scope,
                                           const char *image_name,
                                           QwPdfViewImage *out_image);

/* Releases an entry returned by qw_pdf_view_image_in_scope(). */
QW_API void qw_pdf_view_image_free(QwPdfViewImage *image);

/* One page annotation, with its normal appearance stream when present. */
typedef struct QwPdfViewAnnotation {
    const char *subtype;      /* /Subtype, e.g. "Square", "Widget" */
    QwPdfViewBox rect;        /* /Rect in default user space */
    int has_appearance;       /* /AP /N was a stream (or a state stream) */
    const uint8_t *appearance; /* borrowed decoded stream, valid until close */
    size_t appearance_size;
    QwPdfViewBox appearance_bbox; /* /BBox of the appearance, zeroes if absent */
    int has_matrix;
    QwPdfViewMatrix matrix;   /* /Matrix of the appearance */
    int visible;              /* /OC visibility (1 when absent) */
} QwPdfViewAnnotation;

typedef struct QwPdfViewPageAnnotations {
    size_t struct_size;       /* sizeof(QwPdfViewPageAnnotations) */
    QwPdfViewAnnotation *items; /* malloc-owned */
    size_t count;
} QwPdfViewPageAnnotations;

/*
 * Enumerates /Annots of page `index`. Only the normal appearance (/AP /N) is
 * resolved; a state dictionary picks /AS (or its first entry). Release with
 * qw_pdf_view_page_annotations_free().
 */
QW_API QwStatus qw_pdf_view_page_annotations(
    const QwPdfViewDoc *doc, size_t index,
    QwPdfViewPageAnnotations *out_annotations);

/* Releases an annotation snapshot. Resets the struct; NULL is accepted. */
QW_API void qw_pdf_view_page_annotations_free(
    QwPdfViewPageAnnotations *annotations);

/* A shading resource reduced to what the display list can express.
 * v1 understands axial (type 2: x0 y0 x1 y1) and radial (type 3: x0 y0 r0 x1 y1
 * r1) shadings with an exponential function (type 2): a ramp between two RGB
 * colours. Everything else sets has_ramp = 0. */
#define QW_PDF_VIEW_MAX_STOPS 16u

typedef struct QwPdfViewShading {
    int type;             /* PDF /ShadingType (2 = axial, 3 = radial) */
    double coords[6];     /* axial: x0 y0 x1 y1; radial: x0 y0 r0 x1 y1 r1 */
    int extend[2];        /* /Extend flags */
    double c0[3];         /* start colour, 0..1 RGB (type 2 function) */
    double c1[3];         /* end colour, 0..1 RGB (type 2 function) */
    double exponent;      /* /N of the type 2 function */
    int has_ramp;         /* 1 when a usable ramp is available */
    /* Piecewise ramp; a type 2 function yields two stops, a type 3 stitching
     * function yields stops at every segment boundary (duplicate t values
     * encode hard transitions), and a sampled (type 0) function is flattened
     * to at most 16 stops. Only linear sub-functions (/N == 1) are used. */
    int stop_count;
    double stop_t[QW_PDF_VIEW_MAX_STOPS];
    double stop_rgb[QW_PDF_VIEW_MAX_STOPS][3];
} QwPdfViewShading;

/* An inline image (BI ... ID <data> EI) found in a page content stream.
 * v1 understands unfiltered samples and DCTDecode payloads. */
typedef struct QwPdfViewInlineImage {
    size_t offset;        /* byte offset of "BI" in the decoded page content */
    size_t end_offset;    /* byte offset just past "EI" */
    QwPdfViewImage image; /* payload is malloc-owned; name is NULL */
} QwPdfViewInlineImage;

typedef struct QwPdfViewPageInlineImages {
    size_t struct_size;
    QwPdfViewInlineImage *items; /* malloc-owned */
    size_t count;
} QwPdfViewPageInlineImages;

/* Scans the decoded page content for inline images. */
QW_API QwStatus qw_pdf_view_page_inline_images(
    const QwPdfViewDoc *doc, size_t index,
    QwPdfViewPageInlineImages *out_images);

/* Releases an inline-image snapshot. NULL is accepted. */
QW_API void qw_pdf_view_page_inline_images_free(
    QwPdfViewPageInlineImages *images);

/* A tiling pattern reduced to what the display list can express. v1 accepts
 * PatternType 1 (tiling) and keeps the tile content borrowed from the handle. */
typedef struct QwPdfViewPattern {
    int type;             /* /PatternType (1 = tiling) */
    int paint_type;       /* 1 = coloured, 2 = uncoloured */
    int tiling_type;      /* /TilingType */
    double bbox[4];       /* tile bounding box in pattern space */
    double xstep;         /* horizontal tile spacing */
    double ystep;         /* vertical tile spacing */
    QwPdfViewMatrix matrix; /* pattern space -> default space */
    int has_matrix;
    const uint8_t *content; /* borrowed decoded tile content */
    size_t content_size;
} QwPdfViewPattern;

/* One /PageLabels range: pages [start_page, next_start) share this numbering. */
typedef struct QwPdfViewPageLabel {
    size_t start_page;
    int style;              /* PDF /S: 0 decimal, 1 upper roman, 2 lower roman,
                             * 3 upper alpha, 4 lower alpha */
    int start_number;       /* /St, default 1 */
    char *prefix;           /* malloc-owned /P, may be "" */
} QwPdfViewPageLabel;

/* Catalog /ViewerPreferences subset. */
typedef struct QwPdfViewPreferences {
    int hide_toolbar;
    int hide_menubar;
    int hide_window_ui;
    int fit_window;
    int display_doc_title;
    int direction;          /* /Direction: 0 L2R, 1 R2L */
    int print_scaling_none;
} QwPdfViewPreferences;

QW_API QwStatus qw_pdf_view_page_labels(const QwPdfViewDoc *doc,
                                        QwPdfViewPageLabel **out_items,
                                        size_t *out_count);
QW_API void qw_pdf_view_page_labels_free(QwPdfViewPageLabel *items,
                                         size_t count);

QW_API QwStatus qw_pdf_view_preferences(const QwPdfViewDoc *doc,
                                        QwPdfViewPreferences *out_prefs);

/* Outline (bookmark) node. Children are malloc-owned and recursively freed. */
typedef struct QwPdfViewOutlineItem {
    char *title;             /* malloc-owned UTF-8 */
    int has_destination;     /* destination resolvable to a page */
    size_t page_index;
    int has_xy;              /* destination carries an explicit position */
    double x;
    double y;
    int open;                /* /Count >= 0 */
    struct QwPdfViewOutlineItem *children;
    size_t child_count;
} QwPdfViewOutlineItem;

/* Page link annotation target. */
typedef struct QwPdfViewLink {
    QwPdfViewBox rect;
    int kind;                /* 0 none, 1 page destination, 2 URI */
    size_t page_index;       /* kind 1 */
    int has_xy;
    double x;
    double y;
    char *uri;               /* malloc-owned, kind 2 */
} QwPdfViewLink;

typedef struct QwPdfViewPageLinks {
    size_t struct_size;
    QwPdfViewLink *items;    /* malloc-owned */
    size_t count;
} QwPdfViewPageLinks;

/* Top-level outline items; *out_count may be 0. */
QW_API QwStatus qw_pdf_view_outline(const QwPdfViewDoc *doc,
                                    QwPdfViewOutlineItem **out_items,
                                    size_t *out_count);
QW_API void qw_pdf_view_outline_free(QwPdfViewOutlineItem *items,
                                     size_t count);

/* Link annotations of page `index`. */
QW_API QwStatus qw_pdf_view_page_links(const QwPdfViewDoc *doc, size_t index,
                                       QwPdfViewPageLinks *out_links);
QW_API void qw_pdf_view_page_links_free(QwPdfViewPageLinks *links);

/* Gouraud-shaded triangle mesh (ShadingType 4). Vertices carry position and an
 * RGB colour; triangles index into the vertex array. */
typedef struct QwPdfViewMeshVertex {
    double x;
    double y;
    double rgb[3];
} QwPdfViewMeshVertex;

typedef struct QwPdfViewMeshTriangle {
    uint32_t v0;
    uint32_t v1;
    uint32_t v2;
} QwPdfViewMeshTriangle;

typedef struct QwPdfViewMesh {
    int type;              /* /ShadingType (4) */
    QwPdfViewMeshVertex *vertices;   /* malloc-owned */
    size_t vertex_count;
    QwPdfViewMeshTriangle *triangles; /* malloc-owned */
    size_t triangle_count;
} QwPdfViewMesh;

/* Parses a free-form Gouraud mesh shading from the scope's /Shading dict.
 * Returns ERR_UNSUPPORTED for other shading types or invalid data. */
QW_API QwStatus qw_pdf_view_mesh_in_scope(const QwPdfViewDoc *doc,
                                          const QwPdfViewScope *scope,
                                          const char *name,
                                          QwPdfViewMesh *out_mesh);

/* Releases a mesh. NULL is accepted. */
QW_API void qw_pdf_view_mesh_free(QwPdfViewMesh *mesh);

/* Resolves the pattern named `name` in the scope's /Pattern dictionary. */
QW_API QwStatus qw_pdf_view_pattern_in_scope(const QwPdfViewDoc *doc,
                                             const QwPdfViewScope *scope,
                                             const char *name,
                                             QwPdfViewPattern *out_pattern);

/* Scope for the pattern's own /Resources (parent when the pattern has none). */
QW_API QwStatus qw_pdf_view_scope_pattern(const QwPdfViewDoc *doc,
                                          size_t index,
                                          const QwPdfViewScope *parent,
                                          const char *name,
                                          QwPdfViewScope **out_scope);

/* Type3 glyph: the CharProc content stream plus the font matrix. */
typedef struct QwPdfViewType3Glyph {
    size_t struct_size;
    const uint8_t *content; /* arena owned */
    size_t size;
    int has_matrix;
    double matrix[6];
} QwPdfViewType3Glyph;

QW_API QwStatus qw_pdf_view_font_is_type3(const QwPdfViewDoc *doc,
                                          size_t page_index,
                                          const char *font_name,
                                          int *out_is_type3);

QW_API QwStatus qw_pdf_view_type3_glyph(const QwPdfViewDoc *doc,
                                        size_t page_index,
                                        const char *font_name, uint32_t code,
                                        QwPdfViewType3Glyph *out_glyph);

/* Embedded font program of a page font resource (FontFile/FontFile2/FontFile3),
 * decoded and owned by the document arena. */
typedef struct QwPdfViewFontProgram {
    size_t struct_size;
    const uint8_t *data;
    size_t size;
    int is_cff;             /* 1 for CFF/OpenType outlines (FontFile3) */
    uint16_t units_per_em;  /* TrueType units per em; 0 for CFF */
} QwPdfViewFontProgram;

/* One glyph of a text run: glyph id and advance width in 1000/em units. */
typedef struct QwPdfViewGlyph {
    uint32_t gid;
    uint16_t advance;
} QwPdfViewGlyph;

/* Resolves a shown string in the given scope: the embedded font program plus
 * one glyph entry per character code (2-byte codes for Type0). The caller owns
 * `*out_glyphs` (free with free()). */
QW_API QwStatus qw_pdf_view_text_run_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *font_name,
    const uint8_t *text, size_t length, QwPdfViewFontProgram *out_program,
    QwPdfViewGlyph **out_glyphs, size_t *out_count);

QW_API QwStatus qw_pdf_view_font_program_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *font_name,
    QwPdfViewFontProgram *out_program);

/* Soft mask (/SMask) of an ExtGState: the mask form content and its matrix.
 * `scope` is an owned scope for the form's resources (free with
 * qw_pdf_view_scope_free); `luminosity` is 1 for /S /Luminosity, 0 for Alpha. */
typedef struct QwPdfViewSoftMask {
    size_t struct_size;
    const uint8_t *content;
    size_t size;
    int has_matrix;
    double matrix[6];
    int luminosity;
    QwPdfViewScope *scope;
} QwPdfViewSoftMask;

QW_API QwStatus qw_pdf_view_soft_mask_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope,
    const char *extgstate_name, QwPdfViewSoftMask *out_mask);

QW_API QwStatus qw_pdf_view_soft_mask(const QwPdfViewDoc *doc,
                                      size_t page_index,
                                      const char *extgstate_name,
                                      QwPdfViewSoftMask *out_mask);

/* Unicode scalar for a simple-font character code, using the font's /Encoding
 * (base encoding + /Differences) and /ToUnicode. */
QW_API QwStatus qw_pdf_view_font_unicode(const QwPdfViewDoc *doc,
                                         size_t page_index,
                                         const char *font_name, uint32_t code,
                                         uint32_t *out_codepoint);

/* Glyph name for a simple-font code (/Differences name, else the base
 * encoding's name for the code's Unicode scalar). `out` receives a NUL
 * terminated name. */
QW_API QwStatus qw_pdf_view_font_glyph_name(const QwPdfViewDoc *doc,
                                            size_t page_index,
                                            const char *font_name,
                                            uint32_t code, char *out,
                                            size_t capacity);

/* 1 when the page font is Type0 (composite, 2-byte codes under Identity-H). */
QW_API QwStatus qw_pdf_view_font_is_type0(const QwPdfViewDoc *doc,
                                          size_t page_index,
                                          const char *font_name,
                                          int *out_is_type0);

/* Maps a Type0 character code (CID) to a glyph id through /CIDToGIDMap;
 * Identity is assumed when the map is absent or named Identity. */
QW_API QwStatus qw_pdf_view_font_cid_gid(const QwPdfViewDoc *doc,
                                         size_t page_index,
                                         const char *font_name, uint32_t cid,
                                         uint32_t *out_gid);

/* Advance width of one character code in 1000/em units, from the font's
 * /Widths (simple fonts) or the Type0 descendant's /W and /DW. */
QW_API QwStatus qw_pdf_view_font_advance(const QwPdfViewDoc *doc,
                                         size_t page_index,
                                         const char *font_name, uint32_t code,
                                         uint16_t *out_advance);

QW_API QwStatus qw_pdf_view_font_program(const QwPdfViewDoc *doc,
                                         size_t page_index,
                                         const char *font_name,
                                         QwPdfViewFontProgram *out_program);

/* /ExtGState subset used by the render pipeline. */
typedef struct QwPdfViewExtGState {
    size_t struct_size;
    double fill_alpha;      /* /ca, default 1 */
    double stroke_alpha;    /* /CA, default 1 */
    char blend_mode[32];    /* /BM, default "Normal" */
    int has_soft_mask;      /* /SMask present (not interpreted yet) */
} QwPdfViewExtGState;

/* Resolves the ExtGState named `name` in the scope's /ExtGState dictionary. */
/* Optional-content visibility for a /Properties name in `scope`. A group is
 * visible by default and hidden when listed in /OCProperties /D /OFF. */
QW_API QwStatus qw_pdf_view_oc_visible_in_scope(const QwPdfViewDoc *doc,
                                                const QwPdfViewScope *scope,
                                                const char *property_name,
                                                int *out_visible);

QW_API QwStatus qw_pdf_view_extgstate_in_scope(
    const QwPdfViewDoc *doc, const QwPdfViewScope *scope, const char *name,
    QwPdfViewExtGState *out_state);

/* Resolves the shading named `name` in the scope's /Shading dictionary. */
QW_API QwStatus qw_pdf_view_shading_in_scope(const QwPdfViewDoc *doc,
                                             const QwPdfViewScope *scope,
                                             const char *name,
                                             QwPdfViewShading *out_shading);

/* What an embedder should do about a failure (R12 mapping). */
typedef enum QwPdfViewAction {
    QW_PDF_VIEW_ACTION_NONE = 0,
    QW_PDF_VIEW_ACTION_RETRY = 1,           /* transient: I/O, memory, cancel */
    QW_PDF_VIEW_ACTION_PROMPT_PASSWORD = 2, /* ask the user, then unlock */
    QW_PDF_VIEW_ACTION_REPAIR = 3,          /* try repair_level 1/2 */
    QW_PDF_VIEW_ACTION_REJECT = 4,          /* unsupported or out of budget */
    QW_PDF_VIEW_ACTION_FAIL = 5             /* internal: report a bug */
} QwPdfViewAction;

/* Fills `options` with the defaults (no password, repair_level 0). */
QW_API void qw_pdf_view_options_init(QwPdfViewOptions *options);

/*
 * Opens a PDF from memory. The bytes are copied into the handle arena, so the
 * caller may release its buffer as soon as the call returns.
 *
 * An encrypted document opens successfully with lock state LOCKED: callers use
 * qw_pdf_view_unlock() to supply the password. Only structurally broken input
 * fails here.
 */
QW_API QwStatus qw_pdf_view_open_memory(const void *data, size_t size,
                                        const QwPdfViewOptions *options,
                                        QwPdfViewDoc **out_doc,
                                        QwError *error);

/* Opens a PDF from a UTF-8 path. Same contract as open_memory. */
QW_API QwStatus qw_pdf_view_open_file(const char *utf8_path,
                                      const QwPdfViewOptions *options,
                                      QwPdfViewDoc **out_doc, QwError *error);

/*
 * Reference counting. A document starts with one reference; qw_pdf_view_retain
 * returns the same pointer and qw_pdf_view_release drops one reference. The
 * handle is destroyed when the last reference is released. qw_pdf_view_close
 * is equivalent to qw_pdf_view_release. The counter is atomic, so retain and
 * release may come from different threads; snapshot buffers are charged to an
 * atomic budget as well, so snapshots may be freed by any thread. Read-only
 * page queries are safe concurrently once each thread holds a reference.
 * NULL is accepted by both calls.
 */
QW_API QwPdfViewDoc *qw_pdf_view_retain(QwPdfViewDoc *doc);
QW_API void qw_pdf_view_release(QwPdfViewDoc *doc);

/* Releases the handle. NULL is accepted. */
QW_API void qw_pdf_view_close(QwPdfViewDoc *doc);

/* Last error recorded on the handle; never NULL while the handle is open. */
QW_API const QwError *qw_pdf_view_last_error(const QwPdfViewDoc *doc);

/* Number of pages, or 0 when the page tree could not be indexed. */
QW_API size_t qw_pdf_view_page_count(const QwPdfViewDoc *doc);

/* Current encryption state. */
QW_API QwPdfViewLockState qw_pdf_view_lock_state(const QwPdfViewDoc *doc);

/*
 * Reopens the document with `password`. Returns QW_STATUS_OK and leaves the
 * state UNLOCKED when the password is accepted; returns
 * QW_STATUS_ERR_SECURITY and sets WRONG_PASSWORD otherwise. The handle stays
 * usable in both cases.
 */
QW_API QwStatus qw_pdf_view_unlock(QwPdfViewDoc *doc, const char *password,
                                   QwError *error);

/*
 * Fills the geometry of page `index`. Returns QW_STATUS_ERR_SECURITY while the
 * document is locked, QW_STATUS_ERR_INVALID_ARGUMENT for an out-of-range index
 * or a bad out pointer, and QW_STATUS_OK on success.
 */
QW_API QwStatus qw_pdf_view_page_info(const QwPdfViewDoc *doc, size_t index,
                                      QwPdfViewPageInfo *out_info);

/*
 * Extracts the positioned runs of page `index` (text plus image placeholders).
 * line_id groups runs that share a visual line; the grouping is a heuristic
 * based on vertical overlap, not a full layout analysis.
 *
 * The snapshot owns its strings and array: release it with
 * qw_pdf_view_page_text_free(). Returns QW_STATUS_ERR_SECURITY while locked.
 */
QW_API QwStatus qw_pdf_view_page_text(QwPdfViewDoc *doc, size_t index,
                                      QwPdfViewPageText *out_text);

/* Releases a snapshot. Resets the struct; NULL is accepted. */
QW_API void qw_pdf_view_page_text_free(QwPdfViewPageText *text);

/*
 * Enumerates the image XObjects of page `index` (R4). Codec payloads
 * (DCTDecode/JPXDecode/CCITTFaxDecode/JBIG2Decode) are returned still encoded,
 * after any preceding general filters have been removed; images without an
 * image codec filter are returned as decoded raw samples with
 * media_type "application/octet-stream".
 *
 * The snapshot owns its strings and buffers: release it with
 * qw_pdf_view_page_images_free(). Returns QW_STATUS_ERR_SECURITY while locked.
 */
QW_API QwStatus qw_pdf_view_page_images(QwPdfViewDoc *doc, size_t index,
                                        QwPdfViewPageImages *out_images);

/* Releases an image snapshot. Resets the struct; NULL is accepted. */
QW_API void qw_pdf_view_page_images_free(QwPdfViewPageImages *images);

/*
 * Enumerates the font resources of page index (R4): /BaseFont, /Subtype,
 * embedded-file flags, a best-effort glyph count, /FontBBox and
 * Ascent/Descent in em units. Release with qw_pdf_view_page_fonts_free().
 * Returns QW_STATUS_ERR_SECURITY while locked.
 */
QW_API QwStatus qw_pdf_view_page_fonts(QwPdfViewDoc *doc, size_t index,
                                       QwPdfViewPageFonts *out_fonts);

/* Releases a font snapshot. Resets the struct; NULL is accepted. */
QW_API void qw_pdf_view_page_fonts_free(QwPdfViewPageFonts *fonts);

/*
 * Borrowed decoded content stream of page `index` (all filters applied, page
 * content arrays concatenated). The pointer stays valid until the handle is
 * closed and must not be freed by the caller. Returns ERR_SECURITY while
 * locked.
 */
QW_API QwStatus qw_pdf_view_page_content(const QwPdfViewDoc *doc, size_t index,
                                         const uint8_t **out_bytes,
                                         size_t *out_size);

/* Maps a status to the action an embedder should take (R12). */
QW_API QwPdfViewAction qw_pdf_view_status_action(QwStatus status);

/* Maps a recorded error to an action; the error code refines the status. */
QW_API QwPdfViewAction qw_pdf_view_error_action(const QwError *error);

/*
 * Measured advance of `bytes` in font resource `font_name` (the /Font key used
 * by Tf, e.g. "F1"), in text space points. Simple fonts use /Widths plus
 * MissingWidth; Type0 fonts use /W with /DW. Unknown codes fall back to half an
 * em. `out_width` receives the advance; returns ERR_SECURITY while locked and
 * ERR_UNSUPPORTED when the font resource cannot be resolved.
 */
QW_API QwStatus qw_pdf_view_text_width(const QwPdfViewDoc *doc, size_t index,
                                       const char *font_name, double font_size,
                                       const uint8_t *bytes, size_t length,
                                       double *out_width);

/* ABI version of the linked library. */
QW_API uint32_t qw_pdf_view_abi_version(void);

#ifdef __cplusplus
}
#endif

#endif /* QUIREWISE_PDF_VIEW_PDF_VIEW_H */
