#pragma once

#include "common.h"

// Recover from the image file at `image_path`. A default-mode payload is read
// from the file frame by frame, never whole; any other image (Mastodon, Reddit,
// or one with a broken structure) is read whole.
void recoverDataFromFile(const fs::path& image_path);
