// Single JS derivation of the resource-absence subtype set. The one definition is Go
// learning.ResourceAbsenceClass; config/resource-absence-subtypes.json is its checked-in export and
// a Go test (TestResourceAbsenceSubtypesJSONMatchesGo) fails on drift. Never hand-copy the list.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const RESOURCE_ABSENCE_SUBTYPE_CLASSES = Object.freeze(
  JSON.parse(fs.readFileSync(path.join(here, "..", "config", "resource-absence-subtypes.json"), "utf8")),
);
export const RESOURCE_ABSENCE_SUBTYPES = new Set(Object.keys(RESOURCE_ABSENCE_SUBTYPE_CLASSES));
