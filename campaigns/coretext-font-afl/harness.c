#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <CoreText/CoreText.h>
#include <stdint.h>
#include <string.h>

static uint32_t tag4(const char s[4]) {
  return ((uint32_t)(uint8_t)s[0] << 24) |
         ((uint32_t)(uint8_t)s[1] << 16) |
         ((uint32_t)(uint8_t)s[2] << 8) |
         (uint32_t)(uint8_t)s[3];
}

static void touch_data(CFDataRef data) {
  if (data == NULL) {
    return;
  }
  CFIndex len = CFDataGetLength(data);
  const UInt8 *bytes = CFDataGetBytePtr(data);
  volatile UInt8 sink = 0;
  if (bytes != NULL && len > 0) {
    sink ^= bytes[0];
    sink ^= bytes[len / 2];
    sink ^= bytes[len - 1];
  }
  (void)sink;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    return 2;
  }

  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault, (const UInt8 *)argv[1], (CFIndex)strlen(argv[1]),
      false);
  if (url == NULL) {
    return 0;
  }

  CGDataProviderRef provider = CGDataProviderCreateWithURL(url);
  CFRelease(url);
  if (provider == NULL) {
    return 0;
  }

  CGFontRef font = CGFontCreateWithDataProvider(provider);
  CGDataProviderRelease(provider);
  if (font == NULL) {
    return 0;
  }

  volatile size_t glyph_count = CGFontGetNumberOfGlyphs(font);
  volatile int units_per_em = CGFontGetUnitsPerEm(font);
  volatile CGRect bbox = CGFontGetFontBBox(font);
  (void)glyph_count;
  (void)units_per_em;
  (void)bbox;

  const uint32_t interesting_tags[] = {
      tag4("head"), tag4("hhea"), tag4("maxp"), tag4("cmap"), tag4("name"),
      tag4("OS/2"), tag4("post"), tag4("glyf"), tag4("loca"), tag4("CFF "),
      tag4("GPOS"), tag4("GSUB"), tag4("kern"), tag4("vhea"), tag4("vmtx"),
      tag4("COLR"), tag4("CPAL"), tag4("fvar"), tag4("gvar"), tag4("avar"),
      tag4("STAT"), tag4("mort"), tag4("morx"), tag4("sbix")};
  for (size_t i = 0; i < sizeof(interesting_tags) / sizeof(interesting_tags[0]);
       i++) {
    CFDataRef table = CGFontCopyTableForTag(font, interesting_tags[i]);
    touch_data(table);
    if (table != NULL) {
      CFRelease(table);
    }
  }

  CTFontRef ct_font = CTFontCreateWithGraphicsFont(font, 12.0, NULL, NULL);
  if (ct_font != NULL) {
    volatile CFIndex glyphs = CTFontGetGlyphCount(ct_font);
    volatile CGRect ct_bbox = CTFontGetBoundingBox(ct_font);
    (void)glyphs;
    (void)ct_bbox;

    CFArrayRef tags = CTFontCopyAvailableTables(ct_font, kCTFontTableOptionNoOptions);
    if (tags != NULL) {
      CFIndex count = CFArrayGetCount(tags);
      if (count > 32) {
        count = 32;
      }
      for (CFIndex i = 0; i < count; i++) {
        uintptr_t raw = (uintptr_t)CFArrayGetValueAtIndex(tags, i);
        CFDataRef table = CTFontCopyTable(ct_font, (CTFontTableTag)raw,
                                          kCTFontTableOptionNoOptions);
        touch_data(table);
        if (table != NULL) {
          CFRelease(table);
        }
      }
      CFRelease(tags);
    }

    UniChar chars[] = {'A', 'V', 'H', 'S'};
    CGGlyph glyph_buffer[4] = {0};
    CTFontGetGlyphsForCharacters(ct_font, chars, glyph_buffer, 4);
    CFRelease(ct_font);
  }

  CGFontRelease(font);
  return 0;
}
