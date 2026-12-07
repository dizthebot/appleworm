#include <CoreFoundation/CoreFoundation.h>
#include <ImageIO/ImageIO.h>
#include <string.h>

int main(int argc, char **argv) {
  if (argc < 2) {
    return 2;
  }

  const char *path = argv[1];
  CFURLRef url = CFURLCreateFromFileSystemRepresentation(
      kCFAllocatorDefault, (const UInt8 *)path, (CFIndex)strlen(path), false);
  if (url == NULL) {
    return 0;
  }

  CGImageSourceRef source = CGImageSourceCreateWithURL(url, NULL);
  CFRelease(url);
  if (source == NULL) {
    return 0;
  }

  size_t count = CGImageSourceGetCount(source);
  if (count > 8) {
    count = 8;
  }

  CFDictionaryRef container_props = CGImageSourceCopyProperties(source, NULL);
  if (container_props != NULL) {
    CFRelease(container_props);
  }

  for (size_t i = 0; i < count; i++) {
    CFDictionaryRef props = CGImageSourceCopyPropertiesAtIndex(source, i, NULL);
    if (props != NULL) {
      CFRelease(props);
    }

    CGImageRef image = CGImageSourceCreateImageAtIndex(source, i, NULL);
    if (image != NULL) {
      volatile size_t width = CGImageGetWidth(image);
      volatile size_t height = CGImageGetHeight(image);
      (void)width;
      (void)height;
      CGImageRelease(image);
    }
  }

  CFRelease(source);
  return 0;
}
