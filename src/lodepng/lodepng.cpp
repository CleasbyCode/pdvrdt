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
Altered/trimmed source version for pdvrdt: retains only the PNG decoder core,
header inspection, all standard PNG color types and bit depths (greyscale,
grey+alpha, palette, RGB, RGBA; 1/2/4/8/16-bit; Adam7 interlacing; PLTE/tRNS),
decode-side conversion to 8-bit RGB/RGBA and 16-bit greyscale-to-RGB/RGBA,
custom zlib hooks with exact scanline bounds, strict PLTE validation,
single-IDAT zero-copy, in-place non-interlaced unfiltering, byte-level padding
removal, typed Adam7 passes, and SSE2/SSE4.1/AVX2 scanline unfiltering.
Built-in zlib, CRC, disk I/O, ancillary chunks, the PNG encoder, the C++
wrapper, and unused APIs/conversion targets are removed.
*/

#include "lodepng.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if !defined(LODEPNG_FORCE_SCALAR) && (defined(__SSE2__) || defined(_M_X64) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2))
#if defined(__AVX2__) || defined(__SSE4_1__) || defined(__SSSE3__)
#include <immintrin.h>
#else
#include <emmintrin.h>
#endif
#define LODEPNG_PDVRDT_SSE2 1
#else
#define LODEPNG_PDVRDT_SSE2 0
#endif

const char* LODEPNG_VERSION_STRING = "20260119 (pdvrdt trimmed)";

namespace {

#define CERROR_BREAK(errorvar, code) { errorvar = (code); break; }
#define CERROR_RETURN_ERROR(errorvar, code) { errorvar = (code); return (code); }
#define CERROR_RETURN(errorvar, code) { errorvar = (code); return; }
#define CERROR_TRY_RETURN(call) { unsigned error_ = (call); if(error_) return error_; }

static int lodepng_addofl(size_t a, size_t b, size_t* result) {
  *result = a + b;
  return *result < a;
}

static int lodepng_mulofl(size_t a, size_t b, size_t* result) {
  *result = a * b;
  return (a != 0 && *result / a != b);
}

static unsigned lodepng_read32bitInt(const unsigned char* buffer) {
  return (((unsigned)buffer[0] << 24u) | ((unsigned)buffer[1] << 16u) |
          ((unsigned)buffer[2] << 8u) | (unsigned)buffer[3]);
}

static unsigned char readBitFromReversedStream(size_t* bitpointer, const unsigned char* bitstream) {
  unsigned char result = (unsigned char)((bitstream[(*bitpointer) >> 3u] >> (7u - ((*bitpointer) & 7u))) & 1u);
  ++(*bitpointer);
  return result;
}

static unsigned readBitsFromReversedStream(size_t* bitpointer, const unsigned char* bitstream, size_t nbits) {
  unsigned result = 0;
  for(size_t i = 0; i < nbits; ++i) {
    result <<= 1u;
    result |= (unsigned)readBitFromReversedStream(bitpointer, bitstream);
  }
  return result;
}

static void setBitOfReversedStream(size_t* bitpointer, unsigned char* bitstream, unsigned char bit) {
  if(bit == 0) bitstream[(*bitpointer) >> 3u] &= (unsigned char)(~(1u << (7u - ((*bitpointer) & 7u))));
  else         bitstream[(*bitpointer) >> 3u] |= (unsigned char)(1u << (7u - ((*bitpointer) & 7u)));
  ++(*bitpointer);
}

static unsigned zlib_decompress(unsigned char** out, size_t* outsize, size_t expected_size,
                                const unsigned char* in, size_t insize,
                                const LodePNGDecompressSettings* settings) {
  LodePNGDecompressSettings bounded_settings = *settings;
  if(!settings->custom_zlib) return 87;
  /*pdvrdt: pass the known filtered scanline size to the custom decoder as an
  output bound. Preserve a stricter caller limit and the caller's settings.*/
  if(expected_size && (!bounded_settings.max_output_size || expected_size < bounded_settings.max_output_size)) {
    bounded_settings.max_output_size = expected_size;
  }
  return bounded_settings.custom_zlib(out, outsize, in, insize, &bounded_settings);
}

/* ////////////////////////////////////////////////////////////////////////// */
/* / Chunks                                                                 / */
/* ////////////////////////////////////////////////////////////////////////// */

static unsigned lodepng_chunk_length(const unsigned char* chunk) {
  return lodepng_read32bitInt(chunk);
}

static int lodepng_chunk_type_equals(const unsigned char* chunk, const char* type) {
  return chunk[4] == (unsigned char)type[0] && chunk[5] == (unsigned char)type[1]
      && chunk[6] == (unsigned char)type[2] && chunk[7] == (unsigned char)type[3];
}

static unsigned char lodepng_chunk_type_name_valid(const unsigned char* chunk) {
  for(unsigned i = 0; i != 4; ++i) {
    char c = (char)chunk[4 + i];
    if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) return 0;
  }
  return 1;
}

static unsigned char lodepng_chunk_ancillary(const unsigned char* chunk) {
  return (chunk[4] & 32u) != 0 ? 1u : 0u;
}

static unsigned char lodepng_chunk_reserved(const unsigned char* chunk) {
  return (chunk[6] & 32u) != 0 ? 1u : 0u;
}

static const unsigned char* lodepng_chunk_data_const(const unsigned char* chunk) {
  return &chunk[8];
}

static unsigned lodepng_chunk_check_crc(const unsigned char* chunk) {
  unsigned length = lodepng_chunk_length(chunk);
  unsigned crc = lodepng_read32bitInt(&chunk[(size_t)length + 8u]);
  unsigned checksum = lodepng_crc32(&chunk[4], (size_t)length + 4u);
  return crc != checksum ? 1u : 0u;
}

static const unsigned char* lodepng_chunk_next_const(const unsigned char* chunk, const unsigned char* end) {
  if(chunk >= end) return end;
  size_t available_size = (size_t)(end - chunk);
  size_t total_chunk_length = 0;
  if(available_size < 12u) return end;
  if(lodepng_addofl(lodepng_chunk_length(chunk), 12u, &total_chunk_length)) return end;
  if(total_chunk_length > available_size) return end;
  return chunk + total_chunk_length;
}

/* ////////////////////////////////////////////////////////////////////////// */
/* / Color types, channels, bits                                            / */
/* ////////////////////////////////////////////////////////////////////////// */

static unsigned checkColorValidity(LodePNGColorType colortype, unsigned bd) {
  switch(colortype) {
    case LCT_GREY:       if(!(bd == 1 || bd == 2 || bd == 4 || bd == 8 || bd == 16)) return 37; break;
    case LCT_RGB:        if(!(bd == 8 || bd == 16)) return 37; break;
    case LCT_PALETTE:    if(!(bd == 1 || bd == 2 || bd == 4 || bd == 8)) return 37; break;
    case LCT_GREY_ALPHA: if(!(bd == 8 || bd == 16)) return 37; break;
    case LCT_RGBA:       if(!(bd == 8 || bd == 16)) return 37; break;
    default: return 31;
  }
  return 0;
}

static unsigned getNumColorChannels(LodePNGColorType colortype) {
  switch(colortype) {
    case LCT_GREY:       return 1;
    case LCT_RGB:        return 3;
    case LCT_PALETTE:    return 1;
    case LCT_GREY_ALPHA: return 2;
    case LCT_RGBA:       return 4;
    default:             return 0;
  }
}

static void lodepng_color_mode_alloc_palette(LodePNGColorMode* info) {
  if(!info->palette) info->palette = (unsigned char*)malloc(1024);
  if(!info->palette) return;
  for(size_t i = 0; i != 256u; ++i) {
    info->palette[i * 4u + 0u] = 0;
    info->palette[i * 4u + 1u] = 0;
    info->palette[i * 4u + 2u] = 0;
    info->palette[i * 4u + 3u] = 255;
  }
}

static unsigned lodepng_color_mode_copy(LodePNGColorMode* dest, const LodePNGColorMode* source) {
  lodepng_color_mode_cleanup(dest);
  memcpy(dest, source, sizeof(LodePNGColorMode));
  if(source->palette) {
    dest->palette = (unsigned char*)malloc(1024);
    if(!dest->palette) {
      dest->palettesize = 0;
      return 83;
    }
    memcpy(dest->palette, source->palette, 1024);
  }
  return 0;
}

static int lodepng_color_mode_equal(const LodePNGColorMode* a, const LodePNGColorMode* b) {
  if(a->colortype != b->colortype) return 0;
  if(a->bitdepth != b->bitdepth) return 0;
  /* For non-indexed images, a suggested PLTE or colour-key tRNS does not change
     the raw sample layout when decoding to the same colour type and bit depth. */
  if(a->colortype == LCT_PALETTE) {
    if(a->palettesize != b->palettesize) return 0;
    if(a->palettesize != 0 && (!a->palette || !b->palette)) return 0;
    for(size_t i = 0; i != a->palettesize * 4u; ++i) {
      if(a->palette[i] != b->palette[i]) return 0;
    }
  }
  return 1;
}

static size_t lodepng_get_raw_size_idat(unsigned w, unsigned h, unsigned bpp) {
  size_t line = ((size_t)(w / 8u) * bpp) + 1u + ((size_t)(w & 7u) * bpp + 7u) / 8u;
  return (size_t)h * line;
}

static int lodepng_pixel_overflow(unsigned w, unsigned h,
                                  const LodePNGColorMode* pngcolor,
                                  const LodePNGColorMode* rawcolor) {
  unsigned pbpp = lodepng_get_bpp(pngcolor);
  unsigned rbpp = lodepng_get_bpp(rawcolor);
  size_t bpp = pbpp > rbpp ? pbpp : rbpp;
  size_t numpixels = 0, total = 0, line = 0;

  if(lodepng_mulofl((size_t)w, (size_t)h, &numpixels)) return 1;
  if(lodepng_mulofl(numpixels, 8u, &total)) return 1;
  if(lodepng_mulofl((size_t)(w / 8u), bpp, &line)) return 1;
  if(lodepng_addofl(line, ((size_t)(w & 7u) * bpp + 7u) / 8u, &line)) return 1;
  if(lodepng_addofl(line, 5u, &line)) return 1;
  if(lodepng_mulofl(line, h, &total)) return 1;
  return 0;
}

static void lodepng_info_init(LodePNGInfo* info) {
  lodepng_color_mode_init(&info->color);
  info->compression_method = 0;
  info->filter_method = 0;
  info->interlace_method = 0;
}

static void lodepng_info_cleanup(LodePNGInfo* info) {
  lodepng_color_mode_cleanup(&info->color);
}

/* ////////////////////////////////////////////////////////////////////////// */
/* / Decode-side Color Conversion (targets: 8-bit RGB/RGBA, 16-bit grey->RGB) */
/* ////////////////////////////////////////////////////////////////////////// */

static void getPixelColorsRGBA8(unsigned char* __restrict buffer, size_t numpixels,
                                const unsigned char* __restrict in,
                                const LodePNGColorMode* mode) {
  if(mode->colortype == LCT_GREY) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        unsigned char g = in[i];
        buffer[0] = buffer[1] = buffer[2] = g;
        buffer[3] = 255u;
      }
      if(mode->key_defined) {
        buffer -= numpixels * 4u;
        for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
          if(buffer[0] == mode->key_r) buffer[3] = 0u;
        }
      }
    } else if(mode->bitdepth == 16) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 2u];
        buffer[3] = (mode->key_defined && 256u * in[i * 2u + 0u] + in[i * 2u + 1u] == mode->key_r) ? 0u : 255u;
      }
    } else {
      unsigned highest = (1u << mode->bitdepth) - 1u;
      size_t j = 0;
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        unsigned value = readBitsFromReversedStream(&j, in, mode->bitdepth);
        unsigned char g = (unsigned char)((value * 255u) / highest);
        buffer[0] = buffer[1] = buffer[2] = g;
        buffer[3] = (mode->key_defined && value == mode->key_r) ? 0u : 255u;
      }
    }
  } else if(mode->colortype == LCT_RGB) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = in[i * 3u + 0u];
        buffer[1] = in[i * 3u + 1u];
        buffer[2] = in[i * 3u + 2u];
        buffer[3] = 255u;
      }
      if(mode->key_defined) {
        buffer -= numpixels * 4u;
        for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
          if(buffer[0] == mode->key_r && buffer[1] == mode->key_g && buffer[2] == mode->key_b) {
            buffer[3] = 0u;
          }
        }
      }
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = in[i * 6u + 0u];
        buffer[1] = in[i * 6u + 2u];
        buffer[2] = in[i * 6u + 4u];
        buffer[3] = (mode->key_defined
                     && 256u * in[i * 6u + 0u] + in[i * 6u + 1u] == mode->key_r
                     && 256u * in[i * 6u + 2u] + in[i * 6u + 3u] == mode->key_g
                     && 256u * in[i * 6u + 4u] + in[i * 6u + 5u] == mode->key_b) ? 0u : 255u;
      }
    }
  } else if(mode->colortype == LCT_PALETTE) {
    const unsigned char* palette = mode->palette;
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        const unsigned char* p = &palette[(size_t)in[i] * 4u];
        buffer[0] = p[0];
        buffer[1] = p[1];
        buffer[2] = p[2];
        buffer[3] = p[3];
      }
    } else {
      size_t j = 0;
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        unsigned index = readBitsFromReversedStream(&j, in, mode->bitdepth);
        const unsigned char* p = &palette[(size_t)index * 4u];
        buffer[0] = p[0];
        buffer[1] = p[1];
        buffer[2] = p[2];
        buffer[3] = p[3];
      }
    }
  } else if(mode->colortype == LCT_GREY_ALPHA) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 2u + 0u];
        buffer[3] = in[i * 2u + 1u];
      }
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 4u + 0u];
        buffer[3] = in[i * 4u + 2u];
      }
    }
  } else if(mode->colortype == LCT_RGBA) {
    if(mode->bitdepth == 8) {
      memcpy(buffer, in, numpixels * 4u);
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 4) {
        buffer[0] = in[i * 8u + 0u];
        buffer[1] = in[i * 8u + 2u];
        buffer[2] = in[i * 8u + 4u];
        buffer[3] = in[i * 8u + 6u];
      }
    }
  }
}

static void getPixelColorsRGB8(unsigned char* __restrict buffer, size_t numpixels,
                               const unsigned char* __restrict in,
                               const LodePNGColorMode* mode) {
  if(mode->colortype == LCT_GREY) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = buffer[1] = buffer[2] = in[i];
      }
    } else if(mode->bitdepth == 16) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 2u];
      }
    } else {
      unsigned highest = (1u << mode->bitdepth) - 1u;
      size_t j = 0;
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        unsigned value = readBitsFromReversedStream(&j, in, mode->bitdepth);
        unsigned char g = (unsigned char)((value * 255u) / highest);
        buffer[0] = buffer[1] = buffer[2] = g;
      }
    }
  } else if(mode->colortype == LCT_RGB) {
    if(mode->bitdepth == 8) {
      memcpy(buffer, in, numpixels * 3u);
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = in[i * 6u + 0u];
        buffer[1] = in[i * 6u + 2u];
        buffer[2] = in[i * 6u + 4u];
      }
    }
  } else if(mode->colortype == LCT_PALETTE) {
    const unsigned char* palette = mode->palette;
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        const unsigned char* p = &palette[(size_t)in[i] * 4u];
        buffer[0] = p[0];
        buffer[1] = p[1];
        buffer[2] = p[2];
      }
    } else {
      size_t j = 0;
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        unsigned index = readBitsFromReversedStream(&j, in, mode->bitdepth);
        const unsigned char* p = &palette[(size_t)index * 4u];
        buffer[0] = p[0];
        buffer[1] = p[1];
        buffer[2] = p[2];
      }
    }
  } else if(mode->colortype == LCT_GREY_ALPHA) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 2u + 0u];
      }
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = buffer[1] = buffer[2] = in[i * 4u + 0u];
      }
    }
  } else if(mode->colortype == LCT_RGBA) {
    if(mode->bitdepth == 8) {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = in[i * 4u + 0u];
        buffer[1] = in[i * 4u + 1u];
        buffer[2] = in[i * 4u + 2u];
      }
    } else {
      for(size_t i = 0; i != numpixels; ++i, buffer += 3) {
        buffer[0] = in[i * 8u + 0u];
        buffer[1] = in[i * 8u + 2u];
        buffer[2] = in[i * 8u + 4u];
      }
    }
  }
}

static unsigned convertPixels(unsigned char* out, const unsigned char* in,
                              const LodePNGColorMode* mode_out,
                              const LodePNGColorMode* mode_in,
                              unsigned w, unsigned h) {
  size_t numpixels = (size_t)w * (size_t)h;
  if(mode_in->colortype == LCT_PALETTE && !mode_in->palette) {
    return 107;
  }
  if(lodepng_color_mode_equal(mode_out, mode_in)) {
    memcpy(out, in, lodepng_get_raw_size(w, h, mode_in));
    return 0;
  }
  if(mode_out->bitdepth == 8 && mode_out->colortype == LCT_RGBA) {
    getPixelColorsRGBA8(out, numpixels, in, mode_in);
    return 0;
  }
  if(mode_out->bitdepth == 8 && mode_out->colortype == LCT_RGB) {
    getPixelColorsRGB8(out, numpixels, in, mode_in);
    return 0;
  }
  if(mode_out->bitdepth == 16 && mode_in->bitdepth == 16 &&
     (mode_in->colortype == LCT_GREY || mode_in->colortype == LCT_GREY_ALPHA) &&
     (mode_out->colortype == LCT_RGB || mode_out->colortype == LCT_RGBA)) {
    const int with_alpha = mode_out->colortype == LCT_RGBA;
    for(size_t i = 0; i != numpixels; ++i) {
      unsigned char gh, gl, ah, al;
      if(mode_in->colortype == LCT_GREY) {
        gh = in[i * 2u + 0u];
        gl = in[i * 2u + 1u];
        const unsigned val = 256u * gh + gl;
        ah = al = (mode_in->key_defined && val == mode_in->key_r) ? 0u : 255u;
      } else {
        gh = in[i * 4u + 0u];
        gl = in[i * 4u + 1u];
        ah = in[i * 4u + 2u];
        al = in[i * 4u + 3u];
      }
      if(with_alpha) {
        out[i * 8u + 0u] = out[i * 8u + 2u] = out[i * 8u + 4u] = gh;
        out[i * 8u + 1u] = out[i * 8u + 3u] = out[i * 8u + 5u] = gl;
        out[i * 8u + 6u] = ah;
        out[i * 8u + 7u] = al;
      } else {
        out[i * 6u + 0u] = out[i * 6u + 2u] = out[i * 6u + 4u] = gh;
        out[i * 6u + 1u] = out[i * 6u + 3u] = out[i * 6u + 5u] = gl;
      }
    }
    return 0;
  }
  return 56;
}

/* ////////////////////////////////////////////////////////////////////////// */
/* / Paeth, Unfilter & Adam7                                                / */
/* ////////////////////////////////////////////////////////////////////////// */

static unsigned char paethPredictor(int a, int b, int c) {
  int pa = abs(b - c);
  int pb = abs(a - c);
  int pc = abs(a + b - c - c);
  int best = (pb < pa) ? pb : pa;
  int pred = (pb < pa) ? b : a;
  return (unsigned char)((pc < best) ? c : pred);
}

static const unsigned ADAM7_IX[7] = { 0, 4, 0, 2, 0, 1, 0 };
static const unsigned ADAM7_IY[7] = { 0, 0, 4, 0, 2, 0, 1 };
static const unsigned ADAM7_DX[7] = { 8, 8, 4, 4, 2, 2, 1 };
static const unsigned ADAM7_DY[7] = { 8, 8, 8, 4, 4, 2, 2 };

static void Adam7_dimensions(unsigned passw[7], unsigned passh[7], unsigned w, unsigned h) {
  for(unsigned i = 0; i != 7u; ++i) {
    passw[i] = (w + ADAM7_DX[i] - ADAM7_IX[i] - 1u) / ADAM7_DX[i];
    passh[i] = (h + ADAM7_DY[i] - ADAM7_IY[i] - 1u) / ADAM7_DY[i];
    if(passw[i] == 0) passh[i] = 0;
    if(passh[i] == 0) passw[i] = 0;
  }
}

static void Adam7_getpassvalues(unsigned passw[7], unsigned passh[7],
                                size_t filter_passstart[8],
                                size_t padded_passstart[8],
                                size_t passstart[8],
                                unsigned w, unsigned h, unsigned bpp) {
  Adam7_dimensions(passw, passh, w, h);
  filter_passstart[0] = padded_passstart[0] = passstart[0] = 0;
  for(unsigned i = 0; i != 7u; ++i) {
    size_t pw = passw[i], ph = passh[i];
    size_t linebytes = (pw * bpp + 7u) / 8u;
    filter_passstart[i + 1u] = filter_passstart[i] + ((pw && ph) ? ph * (1u + linebytes) : 0u);
    padded_passstart[i + 1u] = padded_passstart[i] + ph * linebytes;
    passstart[i + 1u] = passstart[i] + (ph * pw * bpp + 7u) / 8u;
  }
}

#if LODEPNG_PDVRDT_SSE2
template<size_t B>
static inline __m128i loadPixelRaw(const unsigned char* p) {
  if constexpr (B == 2u) {
    uint16_t w = 0;
    memcpy(&w, p, 2u);
    return _mm_cvtsi32_si128((int)w);
  } else if constexpr (B == 3u || B == 4u) {
    uint32_t w = 0;
    memcpy(&w, p, 4u);
    return _mm_cvtsi32_si128((int)w);
  } else {
    return _mm_loadl_epi64((const __m128i*)p);
  }
}

template<size_t B>
static inline void storePixelRaw(unsigned char* p, __m128i v) {
  if constexpr (B == 2u) {
    uint16_t w = (uint16_t)_mm_cvtsi128_si32(v);
    memcpy(p, &w, 2u);
  } else if constexpr (B == 4u) {
    uint32_t w = (uint32_t)_mm_cvtsi128_si32(v);
    memcpy(p, &w, 4u);
  } else if constexpr (B == 3u) {
    uint32_t w = (uint32_t)_mm_cvtsi128_si32(v);
    p[0] = (unsigned char)w;
    p[1] = (unsigned char)(w >> 8u);
    p[2] = (unsigned char)(w >> 16u);
  } else if constexpr (B == 8u) {
    _mm_storel_epi64((__m128i*)p, v);
  } else {
    uint64_t w = 0;
    _mm_storel_epi64((__m128i*)&w, v);
    memcpy(p, &w, 4u);
    p[4] = (unsigned char)(w >> 32u);
    p[5] = (unsigned char)(w >> 40u);
  }
}

template<size_t B>
static void unfilterSubSimd(unsigned char* recon, const unsigned char* scanline, size_t length) {
  constexpr size_t LoadBytes = (B == 2u) ? 2u : (B <= 4u ? 4u : 8u);
  __m128i a = _mm_setzero_si128();
  size_t i = 0;
  for(; i + LoadBytes <= length; i += B) {
    __m128i d = loadPixelRaw<B>(scanline + i);
    a = _mm_add_epi8(a, d);
    storePixelRaw<B>(recon + i, a);
  }
  for(; i != length; ++i) {
    recon[i] = (unsigned char)(scanline[i] + (i >= B ? recon[i - B] : 0u));
  }
}

template<size_t B>
static void unfilterAverageSimd(unsigned char* recon, const unsigned char* scanline,
                                const unsigned char* precon, size_t length) {
  constexpr size_t LoadBytes = (B == 2u) ? 2u : (B <= 4u ? 4u : 8u);
  const __m128i ones = _mm_set1_epi8(1);
  __m128i a = _mm_setzero_si128();
  size_t i = 0;
  for(; i + LoadBytes <= length; i += B) {
    __m128i b = loadPixelRaw<B>(precon + i);
    __m128i d = loadPixelRaw<B>(scanline + i);
    /* floor((a + b) / 2) = ceil((a + b) / 2) - ((a ^ b) & 1) in 8-bit lanes. */
    __m128i avg = _mm_sub_epi8(_mm_avg_epu8(a, b), _mm_and_si128(_mm_xor_si128(a, b), ones));
    a = _mm_add_epi8(d, avg);
    storePixelRaw<B>(recon + i, a);
  }
  for(; i != length; ++i) {
    unsigned aa = i >= B ? (unsigned)recon[i - B] : 0u;
    recon[i] = (unsigned char)(scanline[i] + ((aa + precon[i]) >> 1u));
  }
}

template<size_t B>
static void unfilterPaethSimd(unsigned char* recon, const unsigned char* scanline,
                              const unsigned char* precon, size_t length) {
  constexpr size_t LoadBytes = (B == 2u) ? 2u : (B <= 4u ? 4u : 8u);
  const __m128i zero = _mm_setzero_si128();
  const __m128i mask_ff = _mm_set1_epi16(0xFF);
  __m128i a = zero;
  __m128i c = zero;
  size_t i = 0;
  for(; i + LoadBytes <= length; i += B) {
    __m128i b = _mm_unpacklo_epi8(loadPixelRaw<B>(precon + i), zero);
    __m128i d = _mm_unpacklo_epi8(loadPixelRaw<B>(scanline + i), zero);
    __m128i diff_a = _mm_sub_epi16(b, c);
    __m128i diff_b = _mm_sub_epi16(a, c);
    __m128i diff_c = _mm_add_epi16(diff_a, diff_b);
#if defined(__SSSE3__)
    __m128i pa = _mm_abs_epi16(diff_a);
    __m128i pb = _mm_abs_epi16(diff_b);
    __m128i pc = _mm_abs_epi16(diff_c);
#else
    __m128i pa = _mm_max_epi16(diff_a, _mm_sub_epi16(zero, diff_a));
    __m128i pb = _mm_max_epi16(diff_b, _mm_sub_epi16(zero, diff_b));
    __m128i pc = _mm_max_epi16(diff_c, _mm_sub_epi16(zero, diff_c));
#endif
    __m128i pb_lt_pa = _mm_cmpgt_epi16(pa, pb);
#if defined(__SSE4_1__)
    __m128i near = _mm_blendv_epi8(a, b, pb_lt_pa);
#else
    __m128i near = _mm_or_si128(_mm_and_si128(pb_lt_pa, b), _mm_andnot_si128(pb_lt_pa, a));
#endif
    __m128i near_d = _mm_min_epi16(pa, pb);
    __m128i pc_lt = _mm_cmpgt_epi16(near_d, pc);
#if defined(__SSE4_1__)
    __m128i pred = _mm_blendv_epi8(near, c, pc_lt);
#else
    __m128i pred = _mm_or_si128(_mm_and_si128(pc_lt, c), _mm_andnot_si128(pc_lt, near));
#endif
    a = _mm_and_si128(_mm_add_epi16(d, pred), mask_ff);
    c = b;
    storePixelRaw<B>(recon + i, _mm_packus_epi16(a, zero));
  }
  for(; i != length; ++i) {
    if(i < B) {
      recon[i] = (unsigned char)(scanline[i] + precon[i]);
    } else {
      recon[i] = (unsigned char)(scanline[i] + paethPredictor(recon[i - B], precon[i], precon[i - B]));
    }
  }
}
#endif

static unsigned unfilterScanline(unsigned char* recon, const unsigned char* scanline,
                                 const unsigned char* precon,
                                 size_t bytewidth, unsigned char filterType, size_t length) {
  size_t i = 0;
  switch(filterType) {
    case 0:
      if(recon != scanline && length != 0) memmove(recon, scanline, length);
      break;
    case 1: {
#if LODEPNG_PDVRDT_SSE2
      switch(bytewidth) {
        case 2u: unfilterSubSimd<2u>(recon, scanline, length); return 0;
        case 3u: unfilterSubSimd<3u>(recon, scanline, length); return 0;
        case 4u: unfilterSubSimd<4u>(recon, scanline, length); return 0;
        case 6u: unfilterSubSimd<6u>(recon, scanline, length); return 0;
        case 8u: unfilterSubSimd<8u>(recon, scanline, length); return 0;
        default: break;
      }
#endif
      size_t j = 0;
      for(i = 0; i != bytewidth && i != length; ++i) recon[i] = scanline[i];
      for(; i != length; ++i, ++j) recon[i] = (unsigned char)(scanline[i] + recon[j]);
      break;
    }
    case 2:
      if(precon) {
        i = 0;
#if LODEPNG_PDVRDT_SSE2
#if defined(__AVX2__)
        for(; i + 32u <= length; i += 32u) {
          __m256i s = _mm256_loadu_si256((const __m256i*)(scanline + i));
          __m256i p = _mm256_loadu_si256((const __m256i*)(precon + i));
          _mm256_storeu_si256((__m256i*)(recon + i), _mm256_add_epi8(s, p));
        }
#endif
        for(; i + 16u <= length; i += 16u) {
          __m128i s = _mm_loadu_si128((const __m128i*)(scanline + i));
          __m128i p = _mm_loadu_si128((const __m128i*)(precon + i));
          _mm_storeu_si128((__m128i*)(recon + i), _mm_add_epi8(s, p));
        }
#endif
        for(; i != length; ++i) recon[i] = (unsigned char)(scanline[i] + precon[i]);
      } else {
        if(recon != scanline && length != 0) memmove(recon, scanline, length);
      }
      break;
    case 3:
      if(precon) {
#if LODEPNG_PDVRDT_SSE2
        switch(bytewidth) {
          case 2u: unfilterAverageSimd<2u>(recon, scanline, precon, length); return 0;
          case 3u: unfilterAverageSimd<3u>(recon, scanline, precon, length); return 0;
          case 4u: unfilterAverageSimd<4u>(recon, scanline, precon, length); return 0;
          case 6u: unfilterAverageSimd<6u>(recon, scanline, precon, length); return 0;
          case 8u: unfilterAverageSimd<8u>(recon, scanline, precon, length); return 0;
          default: break;
        }
#endif
        size_t j = 0;
        for(i = 0; i != bytewidth && i != length; ++i) {
          recon[i] = (unsigned char)(scanline[i] + (precon[i] >> 1u));
        }
        for(; i != length; ++i, ++j) {
          recon[i] = (unsigned char)(scanline[i] + ((unsigned)(recon[j] + precon[i]) >> 1u));
        }
      } else {
        size_t j = 0;
        for(i = 0; i != bytewidth && i != length; ++i) recon[i] = scanline[i];
        for(; i != length; ++i, ++j) {
          recon[i] = (unsigned char)(scanline[i] + (recon[j] >> 1u));
        }
      }
      break;
    case 4:
      if(precon) {
        if(bytewidth == 1) {
          unsigned char a, b = 0, c, d = 0;
          for(i = 0; i != length; ++i) {
            c = b;
            b = precon[i];
            a = d;
            d = (unsigned char)(scanline[i] + paethPredictor(a, b, c));
            recon[i] = d;
          }
        } else {
#if LODEPNG_PDVRDT_SSE2
          switch(bytewidth) {
            case 2u: unfilterPaethSimd<2u>(recon, scanline, precon, length); return 0;
            case 3u: unfilterPaethSimd<3u>(recon, scanline, precon, length); return 0;
            case 4u: unfilterPaethSimd<4u>(recon, scanline, precon, length); return 0;
            case 6u: unfilterPaethSimd<6u>(recon, scanline, precon, length); return 0;
            case 8u: unfilterPaethSimd<8u>(recon, scanline, precon, length); return 0;
            default: break;
          }
#endif
          for(i = 0; i != bytewidth && i != length; ++i) {
            recon[i] = (unsigned char)(scanline[i] + precon[i]);
          }
          for(; i != length; ++i) {
            recon[i] = (unsigned char)(scanline[i] + paethPredictor(recon[i - bytewidth], precon[i], precon[i - bytewidth]));
          }
        }
      } else {
#if LODEPNG_PDVRDT_SSE2
        switch(bytewidth) {
          case 2u: unfilterSubSimd<2u>(recon, scanline, length); return 0;
          case 3u: unfilterSubSimd<3u>(recon, scanline, length); return 0;
          case 4u: unfilterSubSimd<4u>(recon, scanline, length); return 0;
          case 6u: unfilterSubSimd<6u>(recon, scanline, length); return 0;
          case 8u: unfilterSubSimd<8u>(recon, scanline, length); return 0;
          default: break;
        }
#endif
        size_t j = 0;
        for(i = 0; i != bytewidth && i != length; ++i) recon[i] = scanline[i];
        for(; i != length; ++i, ++j) {
          recon[i] = (unsigned char)(scanline[i] + recon[j]);
        }
      }
      break;
    default:
      return 36;
  }
  return 0;
}

static unsigned validateFilterTypes(const unsigned char* in, unsigned w, unsigned h, unsigned bpp) {
  if(w == 0 || h == 0) return 0;
  size_t linebytes = lodepng_get_raw_size_idat(w, 1, bpp) - 1u;
  size_t stride = 1u + linebytes;
  for(unsigned y = 0; y < h; ++y) {
    if(in[stride * y] > 4u) return 36;
  }
  return 0;
}

static unsigned unfilter(unsigned char* out, const unsigned char* in,
                         unsigned w, unsigned h, unsigned bpp) {
  unsigned char* prevline = 0;
  size_t bytewidth = (bpp + 7u) / 8u;
  size_t linebytes = lodepng_get_raw_size_idat(w, 1, bpp) - 1u;

  for(unsigned y = 0; y < h; ++y) {
    size_t outindex = linebytes * y;
    size_t inindex = (1u + linebytes) * y;
    unsigned char filterType = in[inindex];
    CERROR_TRY_RETURN(unfilterScanline(&out[outindex], &in[inindex + 1u], prevline, bytewidth, filterType, linebytes));
    prevline = &out[outindex];
  }
  return 0;
}

template<size_t Bytes>
static void Adam7_copy_pixels(unsigned char* out, const unsigned char* in, unsigned w,
                              const unsigned passw[7], const unsigned passh[7],
                              const size_t passstart[8]) {
  for(unsigned i = 0; i != 7u; ++i) {
    for(unsigned y = 0; y < passh[i]; ++y) {
      const size_t row = ADAM7_IY[i] + (size_t)y * ADAM7_DY[i];
      unsigned char* dst = out + (row * w + ADAM7_IX[i]) * Bytes;
      const unsigned char* src = in + passstart[i] + (size_t)y * passw[i] * Bytes;
      if(ADAM7_DX[i] == 1) {
        memcpy(dst, src, (size_t)passw[i] * Bytes);
      } else {
        for(size_t x = 0; x < passw[i]; ++x) {
          memcpy(dst + x * ADAM7_DX[i] * Bytes, src + x * Bytes, Bytes);
        }
      }
    }
  }
}

static void Adam7_deinterlace(unsigned char* out, const unsigned char* in,
                              unsigned w, unsigned bpp,
                              const unsigned passw[7], const unsigned passh[7],
                              const size_t passstart[8]) {
  switch(bpp) {
    case 8:  Adam7_copy_pixels<1>(out, in, w, passw, passh, passstart); return;
    case 16: Adam7_copy_pixels<2>(out, in, w, passw, passh, passstart); return;
    case 24: Adam7_copy_pixels<3>(out, in, w, passw, passh, passstart); return;
    case 32: Adam7_copy_pixels<4>(out, in, w, passw, passh, passstart); return;
    case 48: Adam7_copy_pixels<6>(out, in, w, passw, passh, passstart); return;
    case 64: Adam7_copy_pixels<8>(out, in, w, passw, passh, passstart); return;
    default: break;
  }
  for(unsigned i = 0; i != 7u; ++i) {
    size_t ilinebits = (size_t)bpp * passw[i];
    size_t olinebits = (size_t)bpp * w;
    for(unsigned y = 0; y < passh[i]; ++y) {
      for(unsigned x = 0; x < passw[i]; ++x) {
        size_t ibp = (8u * passstart[i]) + ((size_t)y * ilinebits + (size_t)x * bpp);
        size_t obp = (ADAM7_IY[i] + (size_t)y * ADAM7_DY[i]) * olinebits +
                     (ADAM7_IX[i] + (size_t)x * ADAM7_DX[i]) * bpp;
        for(unsigned b = 0; b < bpp; ++b) {
          unsigned char bit = readBitFromReversedStream(&ibp, in);
          setBitOfReversedStream(&obp, out, bit);
        }
      }
    }
  }
}

static void removePaddingBits(unsigned char* out, const unsigned char* in,
                              size_t olinebits, size_t ilinebits, unsigned h) {
  const size_t full = olinebits / 8u;
  const unsigned tail = (unsigned)(olinebits % 8u);
  unsigned pending = 0, bits = 0;
  for(unsigned y = 0; y < h; ++y) {
    for(size_t x = 0; x < full; ++x) {
      pending = (pending << 8u) | in[x];
      *out++ = (unsigned char)(pending >> bits);
    }
    if(tail) {
      pending = (pending << tail) | ((unsigned)in[full] >> (8u - tail));
      bits += tail;
      if(bits >= 8u) {
        bits -= 8u;
        *out++ = (unsigned char)(pending >> bits);
      }
    }
    in += ilinebits / 8u;
  }
  if(bits) *out = (unsigned char)(pending << (8u - bits));
}

static unsigned postProcessScanlines(unsigned char* out, unsigned char* in,
                                     unsigned w, unsigned h, const LodePNGInfo* info_png) {
  unsigned bpp = lodepng_get_bpp(&info_png->color);
  if(bpp == 0) return 31;

  if(info_png->interlace_method == 0) {
    size_t linebits = (size_t)w * bpp;
    if(bpp < 8 && linebits != ((linebits + 7u) / 8u) * 8u) {
      CERROR_TRY_RETURN(unfilter(in, in, w, h, bpp));
      removePaddingBits(out, in, linebits, ((linebits + 7u) / 8u) * 8u, h);
    } else {
      CERROR_TRY_RETURN(unfilter(out, in, w, h, bpp));
    }
  } else {
    unsigned passw[7], passh[7];
    size_t filter_passstart[8], padded_passstart[8], passstart[8];

    Adam7_getpassvalues(passw, passh, filter_passstart, padded_passstart, passstart, w, h, bpp);

    for(unsigned i = 0; i != 7u; ++i) {
      CERROR_TRY_RETURN(unfilter(&in[padded_passstart[i]], &in[filter_passstart[i]], passw[i], passh[i], bpp));
      if(bpp < 8) {
        removePaddingBits(&in[passstart[i]], &in[padded_passstart[i]], (size_t)passw[i] * bpp,
                          (((size_t)passw[i] * bpp + 7u) / 8u) * 8u, passh[i]);
      }
    }
    Adam7_deinterlace(out, in, w, bpp, passw, passh, passstart);
  }
  return 0;
}

/* ////////////////////////////////////////////////////////////////////////// */
/* / PLTE, tRNS & PNG Decode                                                / */
/* ////////////////////////////////////////////////////////////////////////// */

static unsigned readChunk_PLTE(LodePNGColorMode* color, const unsigned char* data, size_t chunkLength) {
  /*pdvrdt: require complete RGB entries before division can hide trailing bytes.
  Invalid PLTE chunks must not be accepted and copied into output PNGs.*/
  if(chunkLength == 0 || chunkLength > 768u || chunkLength % 3u != 0) return 38;
  size_t palettesize = chunkLength / 3u;
  /*Only indexed PNGs limit the entry count by bit depth. Suggested palettes for
  truecolor PNGs may use all 256 entries, including with 16-bit samples.*/
  if(color->colortype == LCT_PALETTE && color->bitdepth < 8 &&
     palettesize > (1u << color->bitdepth)) return 38;
  color->palettesize = palettesize;
  lodepng_color_mode_alloc_palette(color);
  if(!color->palette && color->palettesize) {
    color->palettesize = 0;
    return 83;
  }
  size_t pos = 0;
  for(size_t i = 0; i != color->palettesize; ++i) {
    color->palette[4u * i + 0u] = data[pos++];
    color->palette[4u * i + 1u] = data[pos++];
    color->palette[4u * i + 2u] = data[pos++];
    color->palette[4u * i + 3u] = 255u;
  }
  return 0;
}

static unsigned readChunk_tRNS(LodePNGColorMode* color, const unsigned char* data, size_t chunkLength) {
  if(color->colortype == LCT_PALETTE) {
    if(chunkLength > color->palettesize) return 39;
    for(size_t i = 0; i != chunkLength; ++i) color->palette[4u * i + 3u] = data[i];
  } else if(color->colortype == LCT_GREY) {
    if(chunkLength != 2u) return 40;
    const unsigned mask = color->bitdepth < 16u ? ((1u << color->bitdepth) - 1u) : 0xFFFFu;
    color->key_defined = 1;
    color->key_r = color->key_g = color->key_b = (256u * data[0] + data[1]) & mask;
  } else if(color->colortype == LCT_RGB) {
    if(chunkLength != 6u) return 41;
    const unsigned mask = color->bitdepth < 16u ? ((1u << color->bitdepth) - 1u) : 0xFFFFu;
    color->key_defined = 1;
    color->key_r = (256u * data[0] + data[1]) & mask;
    color->key_g = (256u * data[2] + data[3]) & mask;
    color->key_b = (256u * data[4] + data[5]) & mask;
  } else {
    return 42;
  }
  return 0;
}

static void decodeGeneric(unsigned char** out, unsigned* w, unsigned* h,
                          LodePNGState* state,
                          const unsigned char* in, size_t insize) {
  unsigned char IEND = 0;
  unsigned char idat_ended = 0;
  const unsigned char* chunk;
  unsigned char* idat = 0;
  const unsigned char* single_idat = 0;
  size_t idat_chunks = 0;
  size_t idatsize = 0;
  unsigned char* scanlines = 0;
  size_t scanlines_size = 0, expected_size = 0;

  if(out) *out = 0;
  *w = *h = 0;

  state->error = lodepng_inspect(w, h, state, in, insize);
  if(state->error) return;

  if(lodepng_pixel_overflow(*w, *h, &state->info_png.color, &state->info_raw)) {
    CERROR_RETURN(state->error, 92);
  }

  chunk = &in[33];
  while(!IEND && !state->error) {
    unsigned chunkLength;
    const unsigned char* data;
    size_t pos = (size_t)(chunk - in);
    unsigned unknown = 0;

    if(chunk < in || pos + 12u > insize) {
      CERROR_BREAK(state->error, 30);
    }

    chunkLength = lodepng_chunk_length(chunk);
    if(chunkLength > 2147483647u) {
      CERROR_BREAK(state->error, 63);
    }
    if((size_t)chunkLength + 12u > insize - pos) {
      CERROR_BREAK(state->error, 64);
    }

    data = lodepng_chunk_data_const(chunk);

    if(lodepng_chunk_type_equals(chunk, "IDAT")) {
      if(idat_ended) CERROR_BREAK(state->error, 123);
      size_t newsize = 0;
      if(lodepng_addofl(idatsize, chunkLength, &newsize) || newsize > insize) {
        CERROR_BREAK(state->error, 95);
      }
      if(idat_chunks == 0) {
        single_idat = data;
      } else {
        if(!idat) {
          idat = (unsigned char*)malloc(insize);
          if(!idat) CERROR_BREAK(state->error, 83);
          if(idatsize != 0) memcpy(idat, single_idat, idatsize);
        }
        if(chunkLength != 0) memcpy(idat + idatsize, data, chunkLength);
      }
      ++idat_chunks;
      idatsize = newsize;
    } else if(lodepng_chunk_type_equals(chunk, "IEND")) {
      IEND = 1;
    } else {
      if(idat_chunks != 0) idat_ended = 1;
      if(lodepng_chunk_type_equals(chunk, "PLTE")) {
        state->error = readChunk_PLTE(&state->info_png.color, data, chunkLength);
        if(state->error) break;
      } else if(lodepng_chunk_type_equals(chunk, "tRNS")) {
        state->error = readChunk_tRNS(&state->info_png.color, data, chunkLength);
        if(state->error) break;
      } else {
        if(!lodepng_chunk_type_name_valid(chunk)) CERROR_BREAK(state->error, 121);
        if(lodepng_chunk_reserved(chunk)) CERROR_BREAK(state->error, 122);
        if(!lodepng_chunk_ancillary(chunk)) {
          CERROR_BREAK(state->error, 69);
        }
        unknown = 1;
      }
    }

    if(!state->decoder.ignore_crc && !unknown) {
      if(lodepng_chunk_check_crc(chunk)) CERROR_BREAK(state->error, 57);
    }

    if(!IEND) chunk = lodepng_chunk_next_const(chunk, in + insize);
  }

  if(!state->error && state->info_png.color.colortype == LCT_PALETTE && !state->info_png.color.palette) {
    state->error = 106;
  }
  if(!state->error && idat_chunks == 0) {
    state->error = 35;
  }

  if(!state->error) {
    unsigned bpp = lodepng_get_bpp(&state->info_png.color);
    if(state->info_png.interlace_method == 0) {
      expected_size = lodepng_get_raw_size_idat(*w, *h, bpp);
    } else {
      unsigned passw[7], passh[7];
      Adam7_dimensions(passw, passh, *w, *h);
      for(unsigned i = 0; i != 7u; ++i) {
        expected_size += lodepng_get_raw_size_idat(passw[i], passh[i], bpp);
      }
    }

    const unsigned char* idat_src = idat ? idat : (single_idat ? single_idat : in);
    state->error = zlib_decompress(&scanlines, &scanlines_size, expected_size,
                                   idat_src, idatsize, &state->decoder.zlibsettings);
  }
  if(!state->error && scanlines_size != expected_size) state->error = 91;
  free(idat);

  if(!state->error) {
    if(!out) {
      /* Validation-only decode: check every scanline's filter byte without
         reconstructing or deinterlacing pixels. */
      unsigned bpp = lodepng_get_bpp(&state->info_png.color);
      if(bpp == 0) {
        state->error = 31;
      } else if(state->info_png.interlace_method == 0) {
        state->error = validateFilterTypes(scanlines, *w, *h, bpp);
      } else {
        unsigned passw[7], passh[7];
        size_t filter_passstart[8], padded_passstart[8], passstart[8];
        Adam7_getpassvalues(passw, passh, filter_passstart, padded_passstart, passstart, *w, *h, bpp);
        for(unsigned i = 0; i != 7u && !state->error; ++i) {
          state->error = validateFilterTypes(&scanlines[filter_passstart[i]], passw[i], passh[i], bpp);
        }
      }
    } else if(state->info_png.interlace_method == 0) {
      state->error = postProcessScanlines(scanlines, scanlines, *w, *h, &state->info_png);
      if(!state->error) {
        *out = scanlines;
        scanlines = 0;
      }
    } else {
      size_t outsize = lodepng_get_raw_size(*w, *h, &state->info_png.color);
      *out = (unsigned char*)malloc(outsize ? outsize : 1u);
      if(!*out) state->error = 83;
      if(!state->error) {
        if(state->info_png.color.bitdepth < 8 && outsize != 0) memset(*out, 0, outsize);
        state->error = postProcessScanlines(*out, scanlines, *w, *h, &state->info_png);
      }
    }
  }
  free(scanlines);
}

} /* anonymous namespace */

extern "C" {

void lodepng_decompress_settings_init(LodePNGDecompressSettings* settings) {
  settings->max_output_size = 0;
  settings->custom_zlib = 0;
  settings->custom_context = 0;
}

void lodepng_color_mode_init(LodePNGColorMode* info) {
  info->key_defined = 0;
  info->key_r = info->key_g = info->key_b = 0;
  info->colortype = LCT_RGBA;
  info->bitdepth = 8;
  info->palette = 0;
  info->palettesize = 0;
}

void lodepng_color_mode_cleanup(LodePNGColorMode* info) {
  free(info->palette);
  info->palette = 0;
  info->palettesize = 0;
}

unsigned lodepng_get_bpp(const LodePNGColorMode* info) {
  return getNumColorChannels(info->colortype) * info->bitdepth;
}

size_t lodepng_get_raw_size(unsigned w, unsigned h, const LodePNGColorMode* color) {
  size_t bpp = lodepng_get_bpp(color);
  size_t n = (size_t)w * (size_t)h;
  return ((n / 8u) * bpp) + ((n & 7u) * bpp + 7u) / 8u;
}

void lodepng_state_init(LodePNGState* state) {
  lodepng_decompress_settings_init(&state->decoder.zlibsettings);
  state->decoder.ignore_crc = 0;
  state->decoder.color_convert = 1;
  lodepng_color_mode_init(&state->info_raw);
  lodepng_info_init(&state->info_png);
  state->error = 1;
}

void lodepng_state_cleanup(LodePNGState* state) {
  lodepng_color_mode_cleanup(&state->info_raw);
  lodepng_info_cleanup(&state->info_png);
}

unsigned lodepng_inspect(unsigned* w, unsigned* h, LodePNGState* state,
                         const unsigned char* in, size_t insize) {
  LodePNGInfo* info = &state->info_png;
  if(insize == 0 || in == 0) CERROR_RETURN_ERROR(state->error, 48);
  if(insize < 33u) CERROR_RETURN_ERROR(state->error, 27);

  lodepng_info_cleanup(info);
  lodepng_info_init(info);

  if(in[0] != 137 || in[1] != 80 || in[2] != 78 || in[3] != 71
     || in[4] != 13 || in[5] != 10 || in[6] != 26 || in[7] != 10) {
    CERROR_RETURN_ERROR(state->error, 28);
  }
  if(lodepng_chunk_length(in + 8) != 13u) CERROR_RETURN_ERROR(state->error, 94);
  if(!lodepng_chunk_type_equals(in + 8, "IHDR")) CERROR_RETURN_ERROR(state->error, 29);

  unsigned width = lodepng_read32bitInt(&in[16]);
  unsigned height = lodepng_read32bitInt(&in[20]);
  if(w) *w = width;
  if(h) *h = height;
  info->color.bitdepth = in[24];
  info->color.colortype = (LodePNGColorType)in[25];
  info->compression_method = in[26];
  info->filter_method = in[27];
  info->interlace_method = in[28];

  if(width == 0 || height == 0) CERROR_RETURN_ERROR(state->error, 93);
  state->error = checkColorValidity(info->color.colortype, info->color.bitdepth);
  if(state->error) return state->error;
  if(info->compression_method != 0) CERROR_RETURN_ERROR(state->error, 32);
  if(info->filter_method != 0) CERROR_RETURN_ERROR(state->error, 33);
  if(info->interlace_method > 1u) CERROR_RETURN_ERROR(state->error, 34);

  if(!state->decoder.ignore_crc) {
    unsigned crc = lodepng_read32bitInt(&in[29]);
    unsigned checksum = lodepng_crc32(&in[12], 17u);
    if(crc != checksum) CERROR_RETURN_ERROR(state->error, 57);
  }

  state->error = 0;
  return 0;
}

unsigned lodepng_unfilter(unsigned char* out, const unsigned char* in,
                          unsigned w, unsigned h, unsigned bpp) {
  return unfilter(out, in, w, h, bpp);
}

unsigned lodepng_decode(unsigned char** out, unsigned* w, unsigned* h,
                        LodePNGState* state,
                        const unsigned char* in, size_t insize) {
  if(out) *out = 0;
  decodeGeneric(out, w, h, state, in, insize);
  if(state->error) {
    if(out) {
      free(*out);
      *out = 0;
    }
    return state->error;
  }

  if(!out) {
    if(!state->decoder.color_convert) {
      state->error = lodepng_color_mode_copy(&state->info_raw, &state->info_png.color);
    }
    return state->error;
  }

  if(!state->decoder.color_convert || lodepng_color_mode_equal(&state->info_raw, &state->info_png.color)) {
    if(!state->decoder.color_convert) {
      state->error = lodepng_color_mode_copy(&state->info_raw, &state->info_png.color);
      if(state->error) {
        free(*out);
        *out = 0;
      }
    }
    return state->error;
  }

  unsigned char* data = *out;
  if(!((state->info_raw.colortype == LCT_RGB || state->info_raw.colortype == LCT_RGBA)
       && (state->info_raw.bitdepth == 8 || state->info_raw.bitdepth == 16))) {
    free(data);
    *out = 0;
    state->error = 56;
    return 56;
  }

  size_t outsize = lodepng_get_raw_size(*w, *h, &state->info_raw);
  unsigned char* converted = (unsigned char*)malloc(outsize ? outsize : 1u);
  if(!converted) {
    free(data);
    *out = 0;
    state->error = 83;
    return 83;
  }
  state->error = convertPixels(converted, data, &state->info_raw, &state->info_png.color, *w, *h);
  free(data);
  if(state->error) {
    free(converted);
    *out = 0;
    return state->error;
  }
  *out = converted;
  return 0;
}

const char* lodepng_error_text(unsigned code) {
  switch(code) {
    case 0:   return "no error, everything went ok";
    case 1:   return "nothing done yet";
    case 27:  return "PNG file is smaller than a PNG header";
    case 28:  return "incorrect PNG signature, it's no PNG or corrupted";
    case 29:  return "first chunk is not the header chunk";
    case 30:  return "chunk length too large, chunk broken off at end of file";
    case 31:  return "illegal PNG color type or bpp";
    case 32:  return "illegal PNG compression method";
    case 33:  return "illegal PNG filter method";
    case 34:  return "illegal PNG interlace method";
    case 35:  return "no IDAT chunk";
    case 36:  return "illegal PNG filter type encountered";
    case 37:  return "illegal bit depth for this color type given";
    case 38:  return "invalid PLTE size: expected 1-256 complete RGB entries, limited by bit depth for indexed PNG";
    case 39:  return "tRNS chunk before PLTE or has more entries than palette size";
    case 40:  return "tRNS chunk has wrong size for grayscale image";
    case 41:  return "tRNS chunk has wrong size for RGB image";
    case 42:  return "tRNS chunk appeared while it was not allowed for this color type";
    case 48:  return "empty input buffer given to decoder";
    case 52:  return "zlib decompression failed";
    case 56:  return "given output image colortype or bitdepth not supported for color conversion";
    case 57:  return "invalid CRC encountered (checking CRC can be disabled)";
    case 63:  return "length of a chunk too long, max allowed for PNG is 2147483647 bytes per chunk";
    case 64:  return "chunk exceeds input buffer";
    case 69:  return "unknown chunk type with 'critical' flag encountered by the decoder";
    case 83:  return "memory allocation failed";
    case 87:  return "must provide custom_zlib decompression callback";
    case 91:  return "invalid decompressed idat size";
    case 92:  return "integer overflow due to too many pixels";
    case 93:  return "zero width or height is invalid";
    case 94:  return "header chunk must have a size of 13 bytes";
    case 95:  return "integer overflow with combined idat chunk size";
    case 106: return "PNG file must have PLTE chunk if color type is palette";
    case 107: return "color convert from palette mode requested without setting the palette data in it";
    case 109: return "tried to decompress zlib or deflate data larger than desired max_output_size";
    case 121: return "invalid chunk type name: may only contain [a-zA-Z]";
    case 122: return "invalid chunk type name: third character must be uppercase";
    case 123: return "IDAT chunks must be consecutive";
    default:  return "unknown error code";
  }
}

} /* extern "C" */
