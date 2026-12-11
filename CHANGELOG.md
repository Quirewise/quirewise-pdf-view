# Changelog

## 0.58.0 - 2026-12-11

- Fix heap corruption found by mutation fuzzing: a malformed image dict
  could inflate /Height so width*height*components exceeded the decoded
  payload, and the in-place ICC conversion then wrote past the buffer.
  ICC conversions now require the samples to fit the payload, and raw
  images with a size mismatch are skipped instead of exposed.


## 0.57.0 - 2026-12-11

- Deterministic mutation fuzz smoke test (pdf_view_fuzz_smoke): 80 runs
  per seed for text-lines/annot-square/cropbox, driving open, page info,
  text, char quads, images and annotations. No crashes; opened/rejected
  counts are printed per seed.


## 0.56.0 - 2026-12-11

- mBA (lut8Type) A curves: the 8-bit input tables are applied before the
  CLUT, matching the mAB pipeline. CMYK profiles using lut8Type with
  input curves no longer fall back to the naive conversion.


## 0.55.0 - 2026-12-11

- ICC RGB profiles with an A2B0 mAB tag now use the full lut16Type
  pipeline (A curves, 3D CLUT, M curves, optional 3x3 matrix, B
  curves) before falling back to the rXYZ/rTRC matrix path.


## 0.54.0 - 2026-12-11

- The text-layer example now also exercises qw_pdf_view_page_char_quads
  (safe after the 0.53.0 font-cache fix) and asserts quads are non-empty
  with finite corners and ordered bounding boxes.


## 0.53.0 - 2026-12-11

- Fix a use-after-free: the PDF extractor cached fonts in the
  document while the font memory lived in the per-snapshot arena. A
  second page_text (or page_char_quads after page_text) dereferenced
  the cleared arena and crashed. The cache is now dropped before the
  arena is destroyed; two sequential snapshots are covered by tests.


## 0.52.0 - 2026-12-11

- Runnable text-layer example (examples/text_layer.c) checked by CTest:
  opens a document, prints the runs of the first page, and asserts bbox
  ordering plus non-decreasing line ids.


## 0.50.0 - 2026-12-11

- ICC mAB A curves (input curves) are applied before the CLUT; B curves
  are optional (offset 0 = identity). Fixes the CLUT precision byte
  offset (input-channel count, not 16). mAB/mBA fixtures now prove the
  conversion instead of matching the naive CMYK fallback.


## 0.49.0 - 2026-12-11

- Reference counted handles: qw_pdf_view_retain / qw_pdf_view_release,
  with qw_pdf_view_close as release. A retained handle stays usable after
  one release; the document is destroyed at the last reference.


## 0.48.0 - 2026-12-11

- ICC A2B0 mBA (lut8Type) for CMYK: optional 256-entry B tables plus an
  8-bit CLUT, with the same Lab/XYZ PCS handling. Adds an image-icc-mba
  fixture.


## 0.47.0 - 2026-12-11

- Text runs are ordered within their line by the baseline projection,
  so rotated lines read in visual order regardless of the content
  stream order. Adds a text-rotated-order fixture.


## 0.46.0 - 2026-12-11

- ICC A2B0 mAB (lut16Type) for CMYK: B curves plus the CLUT, with the
  same Lab/XYZ PCS handling. Profiles needing A/M curves or a matrix
  keep the existing fallback. Adds an image-icc-mab fixture.


## 0.45.0 - 2026-12-11

- ICC A2B0 mft1 (8-bit CLUT, no tables) for CMYK profiles, with the same
  Lab/XYZ PCS handling as mft2. Adds an image-icc-mft1 fixture.


## 0.44.0 - 2026-12-11

- CalGray: /WhitePoint and /Gamma are applied; the gray value is CIE
  luminance Y, X/Z follow the white chromaticity, then D50 normalisation
  and sRGB encoding. Adds an image-calgray fixture (gamma 0.5 lifts 128
  to ~219).


## 0.43.0 - 2026-12-11

- ICCBased Lab PCS: profiles whose PCS signature is Lab convert A2B0
  output through L*/a*/b* into sRGB (D50 white). XYZ profiles keep the
  existing path.


## 0.42.0 - 2026-12-11

- Line grouping follows the text direction: vertical baselines (from the text-space matrix, else bbox aspect) cluster by x centre, horizontal text by y centre. Adds a text-rotated-lines fixture whose parallel rotated lines get distinct line ids.


## 0.41.0 - 2026-12-11

- CalRGB: /WhitePoint, /Gamma (single or per-channel) and /Matrix are applied, the white point is normalised onto D50 and the result is sRGB encoded. Adds an image-calrgb fixture (red stays red, neutral 128 becomes 188).


## 0.40.0 - 2026-12-11

- ICCBased gray: N=1 kTRC curves (identity, gamma or sampled) are applied and the PCS luminance is sRGB encoded. Adds an image-icc-gray fixture (gray 128 becomes ~187).


## 0.39.0 - 2026-12-11

- Rotated text quads: QwPdfViewCharQuad carries four corners following the baseline and up vectors (ABI 33); text runs expose origin and text-space linear part. Adds text-rotated fixture; codes A/B keep a vertical baseline.


## 0.38.0 - 2026-12-11

- Character quads now carry the source character code: text runs are split per UTF-8 sequence using the font advance, so QwPdfViewCharQuad.code is populated (A/B/C/D in the text-lines test). Rasterised text-layer runs remain a code-0 fallback.


## 0.37.0 - 2026-12-11

- ICCBased CMYK: A2B0 mft2 LUT (4 input channels, 3 PCS outputs, CLUT interpolation) converts CMYK images to sRGB; profiles without A2B0 keep the existing CMYK formula.


## 0.36.0 - 2026-12-11

- Lab colour space: /Lab images are converted to sRGB (white point
  normalised onto D50, neutral Lab stays neutral). Adds an image-lab
  fixture; L=50 renders as mid grey, L=100 as white.


## 0.35.0 - 2026-12-11

- R5 character quad API: qw_pdf_view_page_char_quads collects the
  per-character bbox and line_id from the text layer (ABI 32); test
  checks order, line separation and non-degenerate quads.


## 0.31.2 - 2026-12-11

- R5 text layer coverage: text-lines fixture asserts combined text runs plus
  per-character quad runs and distinct visual line ids (view test), with raster
  and render goldens.

## 0.34.0 - 2026-12-10

- Form XObjects expose their /Group transparency dictionary:
  has_group, group_isolated (/I) and group_knockout (/K) (ABI 29).


## 0.33.0 - 2026-12-10

- ICC colour conversion for /ICCBased RGB images: parses matrix/TRC
  profiles (rXYZ/gXYZ/bXYZ + rTRC/gTRC/bTRC curv tags), applies the TRCs,
  the profile matrix and the D50-adapted sRGB matrix, then sRGB-encodes
  the samples. Profiles that do not parse fall back to raw samples.


## 0.32.0 - 2026-12-10

- Soft masks resolve in any scope:
  qw_pdf_view_soft_mask_in_scope() looks the ExtGState up in the given
  scope's resources, so /SMask inside form XObjects and annotation
  appearances works (ABI 28).


## 0.31.1 - 2026-12-10

- Fix: Type0 CFF text runs resolve CIDs through the CFF charset
  (qw_pdf_cff_gid_for_cid) instead of assuming GID == CID.


## 0.31.0 - 2026-12-10

- Scope-aware text runs: qw_pdf_view_font_program_in_scope() and
  qw_pdf_view_text_run_in_scope() resolve the font program, glyph ids and
  advances against an arbitrary scope, so text inside form XObjects and
  annotations uses its own resources (ABI 27).


## 0.30.0 - 2026-12-10

- Type3 fonts: qw_pdf_view_font_is_type3() and qw_pdf_view_type3_glyph()
  expose the CharProc content stream and FontMatrix for a character code
  (ABI 26).


## 0.29.0 - 2026-12-10

- Image colour spaces: /Indexed images (string or stream palettes, 1/2/4/8
  bit indices, DeviceGray/RGB/CMYK base) are expanded to RGB samples, and
  /ICCBased images take their component count from the profile /N. Public
  structs are unchanged (no ABI bump).


## 0.28.0 - 2026-12-10

- Image /SMask: QwPdfViewImage carries the decoded 8-bit mask
  (mask/mask_size/mask_width/mask_height), released with the image
  (ABI 25).


## 0.27.0 - 2026-12-10

- Glyph names: qw_pdf_view_font_glyph_name() resolves a simple-font code
  to its /Differences name or the base encoding's Adobe glyph name
  (ABI 24). The /Differences fixture asserts "eacute".


## 0.26.0 - 2026-12-10

- Simple-font code mapping: qw_pdf_view_font_unicode() resolves a
  character code through /Encoding (base encoding + /Differences) and
  /ToUnicode (ABI 23). Added a /Differences fixture and test.


## 0.25.0 - 2026-12-10

- Soft masks: qw_pdf_view_soft_mask() returns the /SMask form content,
  matrix, luminosity flag and an owned resources scope (ABI 22).


## 0.24.0 - 2026-12-10

- Type0 fonts: qw_pdf_view_font_is_type0() and
  qw_pdf_view_font_cid_gid() (CIDToGIDMap stream or Identity). ABI 21.
  font_program() now falls back to DescendantFonts descriptors.


## 0.23.0 - 2026-12-10

- Font advances: qw_pdf_view_font_advance() returns the 1000/em width
  from /Widths (simple fonts) or the Type0 descendant /W and /DW
  (ABI 20).


## 0.22.0 - 2026-12-09

- Font programs: qw_pdf_view_font_program() returns the decoded
  FontFile/FontFile2/FontFile3 bytes, the CFF flag and TrueType
  units-per-em (Type0 descendant descriptors supported). ABI 19.


## 0.21.0 - 2026-12-09

- ExtGState lookup: qw_pdf_view_extgstate_in_scope() exposes /ca, /CA,
  /BM and whether /SMask exists (ABI 18).


## 0.20.0 - 2026-12-09

- Tensor-product patch meshes (ShadingType 7): 16 control points are mapped
  through the ISO order (four-by-four pole grid), evaluated as a bicubic
  Bezier surface on a 6x6 sample grid, with bilinear corner colours and patch
  byte alignment. ABI stays 17.


## 0.19.0 - 2026-12-09

- Coons patch meshes (ShadingType 6) are tessellated into the same vertex /
  triangle tables: the 12 boundary control points are read clockwise, the
  four interior points are derived from the Coons surface, corner colours are
  interpolated bilinearly, and each patch is byte aligned after its colours.
  ABI stays 17.


## 0.18.0 - 2026-12-09

- Navigation extras: qw_pdf_view_page_labels() returns /PageLabels ranges
  (start page, style, start number, prefix) and qw_pdf_view_preferences()
  returns the /ViewerPreferences subset (hide flags, fit window, doc title,
  direction, print scaling). ABI 17.


## 0.17.0 - 2026-12-09

- Navigation: qw_pdf_view_outline() returns the bookmark tree (title,
  destination page/position, open state, children) and qw_pdf_view_page_links()
  returns link annotations with either a page destination or a URI.
  Destinations resolve explicit arrays and name-tree entries; both snapshots
  are malloc-owned with dedicated free functions (ABI 16).


## 0.16.0 - 2026-12-09

- Lattice-form Gouraud meshes (ShadingType 5) are accepted by
  qw_pdf_view_mesh_in_scope(): /VerticesPerRow drives vertex reading and the
  two-triangles-per-cell expansion. ABI stays 15.


## 0.15.0 - 2026-12-09

- Free-form Gouraud meshes: qw_pdf_view_mesh_in_scope() parses ShadingType 4
  streams (bit-packed flags/coordinates/components, /Decode) into vertices
  with RGB and triangle indices; qw_pdf_view_mesh_free() releases it (ABI 15).
  Shading streams are now also accepted by the ramp lookup.


## 0.14.0 - 2026-12-09

- Inline images: qw_pdf_view_page_inline_images() scans the decoded page
  content for BI/ID/EI regions and exposes the payload (malloc-owned), its
  media type, dimensions and the byte offsets of BI/EI. Unfiltered samples
  and DCTDecode are handled; other filters are skipped (ABI 14).


## 0.13.0 - 2026-12-09

- Sampled functions (FunctionType 0) are flattened into the shading ramp:
  /Size, /Domain, /Range, /Decode and 8/16-bit samples are honoured, and at
  most 16 stops are kept by even stride. Other bit depths report
  has_ramp = 0. ABI 13.


## 0.12.0 - 2026-12-09

- Shading ramps become explicit: every supported shading carries up to 16
  stops (t, RGB). A type 2 function yields two stops; a type 3 stitching
  function yields one pair per linear segment, and its endpoint colours are
  mirrored into c0/c1 for consumers that only read those. ABI 12.


## 0.11.0 - 2026-12-09

- Tiling patterns (PatternType 1): qw_pdf_view_pattern_in_scope() exposes
  paint type, bbox, XStep/YStep, /Matrix and the decoded tile content, and
  qw_pdf_view_scope_pattern() gives the tile its own resource scope (ABI 11).


## 0.10.0 - 2026-12-09

- Shading lookup also covers radial shadings (type 3): /Coords carries six
  values (x0 y0 r0 x1 y1 r1). The struct grew, so ABI is 10.


## 0.9.0 - 2026-12-09

- `qw_pdf_view_shading_in_scope()` resolves a /Shading entry in the active
  scope and exposes the axial (type 2) case with an exponential function
  (type 2): coordinates, extend flags, RGB endpoints and /N (ABI 9).
  Unsupported shading kinds report has_ramp = 0 instead of failing.


## 0.8.0 - 2026-12-09

- Resource scopes replace the form-name variants: qw_pdf_view_scope_page(),
  scope_form() and scope_annotation() build a chain of /Resources, and
  qw_pdf_view_text_width_in_scope()/qw_pdf_view_image_in_scope() resolve
  names against it. Scopes belong to the handle and are freed explicitly.
  ABI 8 (the form-name scoped entry points are gone).


## 0.7.0 - 2026-12-09

- `qw_pdf_view_page_annotations()` lists /Annots with subtype, /Rect and the
  decoded normal appearance (/AP /N stream, or the /AS state stream), its
  /BBox and /Matrix (ABI 7).


## 0.6.0 - 2026-12-09

- Scoped resource lookups: `qw_pdf_view_text_width_scoped()` resolves the
  font against a Form's /Resources (falling back to the page), and
  `qw_pdf_view_xobject_image()` extracts a single image from either scope.
- `qw_pdf_view_image_free()` releases single-image results. ABI 6.


## 0.5.0 - 2026-12-09

- `qw_pdf_view_page_forms()` enumerates Form XObjects with filters-decoded
  borrowed content, /Matrix and /BBox (ABI 5).
- `qw_pdf_view_text_width()` (0.4.0, ABI 4) measures advances for simple and
  Type0 fonts.


## 0.3.0 - 2026-12-09

- QwPdfViewRun carries the image placeholder payload (image_data/image_size),
  owned by the snapshot and charged to the handle budget. ABI bumped to 3.

## 0.2.0 - 2026-12-09

- R4 font description: qw_pdf_view_page_fonts() (BaseFont, Subtype, embedded
  file flags, best-effort glyph count, FontBBox, Ascent/Descent in em units).
- R9 handle budget: snapshots are charged to QwLimits.max_memory and released
  on free; max_bytes rejects oversized input at open. Snapshot entry points
  take a mutable handle because they charge it. ABI bumped to 2.

## 0.1.0 - 2026-12-09

- New package: application-facing PDF handle layer over `quirewise-pdf`.
- `qw_pdf_view_open_memory/open_file/close`, `qw_pdf_view_page_count`,
  `qw_pdf_view_page_info` (MediaBox/CropBox/Rotate/UserUnit).
- Three-state encryption contract (`UNLOCKED`/`LOCKED`/`WRONG_PASSWORD`) with
  in-place `qw_pdf_view_unlock`.
- `quirewise-pdf` now installs `quirewise/pdf/internal/pdf_internal.h`.
