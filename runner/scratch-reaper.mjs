const REAP_INPUT_EXT = [
  "exr", "usdz", "usd", "usdc", "usda", "ktx", "ktx2", "dmg", "aea", "heic",
  "heif", "jp2", "jpf", "jpx", "tiff", "tif", "png", "jpg", "jpeg", "gif", "bmp",
  "webp", "avif", "bin", "dat", "raw", "dds", "mov", "mp4", "wav", "flac", "aac",
  "core",
];

const VARIANT_MANAGED_WORK_DIRS = [
  "variant-kernel",
  "variant-kernel-ios",
  "variant-kernel-ipados",
  "variant-diff",
  "variant-diff-ios",
  "variant-diff-ipados",
];

function shellQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`;
}

export function buildScratchReapCommand(work, aggressive) {
  const q = shellQuote(work);
  const bigAge = aggressive ? 1 : 10;
  const inputAge = aggressive ? 5 : 60;
  const inputClause = REAP_INPUT_EXT.map((ext) => `-iname '*.${ext}'`).join(" -o ");
  const protectedPaths = [
    `${work}/leads/*/evidence/*`,
    `${work}/leads/*/notes/*`,
    ...VARIANT_MANAGED_WORK_DIRS.flatMap((name) => [`${work}/${name}`, `${work}/${name}/*`]),
  ];
  const prune = `\\( ${protectedPaths.map((p) => `-path ${shellQuote(p)}`).join(" -o ")} \\) -prune -o`;

  return `find ${q} ${prune} -type f -size +25M -mmin +${bigAge} -exec rm -f {} + 2>/dev/null;`
    + `find ${q} ${prune} -type f \\( ${inputClause} \\) -mmin +${inputAge} -exec rm -f {} + 2>/dev/null;`
    + `find ${q} ${prune} -type d -empty -exec rmdir {} + 2>/dev/null`;
}
