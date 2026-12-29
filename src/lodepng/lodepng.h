/*
LodePNG version 20260119 (trimmed decoder-only subset for pdvrdt)

Copyright (c) 2005-2026 Lode Vandevenne

This software is provided 'as-is', without any express or implied
warranty. In no event will the authors be held liable for any damages
arising from the use of this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the following restrictions:

    1. The origin of this software must not be misrepresented; you must not
    claim that you wrote the original software. If you use this software
    in a product, an acknowledgment in the product documentation would be
    appreciated but is not required.

    2. Altered source versions must be plainly marked as such, and must not be
    misrepresented as being the original software.

    3. This notice may not be removed or altered from any source
    distribution.
*/

/*
Altered/trimmed source version for pdvrdt: retains only the C PNG decoder core,
header inspection, all standard PNG color types and bit depths (greyscale,
grey+alpha, palette, RGB, RGBA; 1/2/4/8/16-bit; Adam7 interlacing; PLTE/tRNS),
decode-side conversion to 8-bit RGB/RGBA and 16-bit greyscale-to-RGB/RGBA,
custom zlib hooks with exact scanline bounds, strict PLTE validation,
single-IDAT zero-copy, in-place non-interlaced unfiltering, and SIMD scanline
unfiltering. Built-in zlib, CRC, disk I/O, ancillary chunks, the entire PNG
encoder, the C++ wrapper, and unused APIs/conversion targets have been removed.
*/

#ifndef LODEPNG_H
#define LODEPNG_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

extern const char* LODEPNG_VERSION_STRING;

typedef enum LodePNGColorType {
  LCT_GREY = 0,       /* grayscale: 1,2,4,8,16 bit */
  LCT_RGB = 2,        /* RGB: 8,16 bit */
  LCT_PALETTE = 3,    /* palette: 1,2,4,8 bit */
  LCT_GREY_ALPHA = 4, /* grayscale with alpha: 8,16 bit */
  LCT_RGBA = 6,       /* RGB with alpha: 8,16 bit */
  LCT_MAX_OCTET_VALUE = 255
} LodePNGColorType;

typedef struct LodePNGDecompressSettings LodePNGDecompressSettings;
struct LodePNGDecompressSettings {
  size_t max_output_size;
  unsigned (*custom_zlib)(unsigned char**, size_t*,
                          const unsigned char*, size_t,
                          const LodePNGDecompressSettings*);
  const void* custom_context;
};

void lodepng_decompress_settings_init(LodePNGDecompressSettings* settings);

typedef struct LodePNGColorMode {
  LodePNGColorType colortype;
  unsigned bitdepth;
  unsigned char* palette;
  size_t palettesize;
  unsigned key_defined;
  unsigned key_r;
  unsigned key_g;
  unsigned key_b;
} LodePNGColorMode;

void lodepng_color_mode_init(LodePNGColorMode* info);
void lodepng_color_mode_cleanup(LodePNGColorMode* info);
unsigned lodepng_get_bpp(const LodePNGColorMode* info);
size_t lodepng_get_raw_size(unsigned w, unsigned h, const LodePNGColorMode* color);

typedef struct LodePNGInfo {
  unsigned compression_method;
  unsigned filter_method;
  unsigned interlace_method;
  LodePNGColorMode color;
} LodePNGInfo;

typedef struct LodePNGDecoderSettings {
  LodePNGDecompressSettings zlibsettings;
  unsigned ignore_crc;
  unsigned color_convert;
} LodePNGDecoderSettings;

typedef struct LodePNGState {
  LodePNGDecoderSettings decoder;
  LodePNGColorMode info_raw;
  LodePNGInfo info_png;
  unsigned error;
} LodePNGState;

void lodepng_state_init(LodePNGState* state);
void lodepng_state_cleanup(LodePNGState* state);

unsigned lodepng_inspect(unsigned* w, unsigned* h, LodePNGState* state,
                         const unsigned char* in, size_t insize);

unsigned lodepng_decode(unsigned char** out, unsigned* w, unsigned* h,
                        LodePNGState* state,
                        const unsigned char* in, size_t insize);

/* Unfilter non-interlaced scanlines (supports in-place out == in). */
unsigned lodepng_unfilter(unsigned char* out, const unsigned char* in,
                          unsigned w, unsigned h, unsigned bpp);

const char* lodepng_error_text(unsigned code);

/* Provided externally by pdvrdt (lodepng_crc32.cpp via libdeflate_crc32). */
unsigned lodepng_crc32(const unsigned char* data, size_t length);

#ifdef __cplusplus
}
#endif

#endif /* LODEPNG_H */
