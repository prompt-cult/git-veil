import GitVeil.DirectoryArchive

open GitVeil.SecurityModel

private def bit (b : Bool) : String := if b then "1" else "0"

/-- Component token used by the shared table encoding. Empty, `.`, `..`,
and literal components map to single tokens so rows are space-free. -/
private def encComp : String → String
  | "" => "0"
  | "." => "1"
  | ".." => "2"
  | s => s

private def joinSlash : List String → String
  | [] => ""
  | [s] => s
  | s :: ss => s ++ "/" ++ joinSlash ss

private def encPath : List String → String
  | [] => "-"
  | ps => joinSlash (ps.map encComp)

private def kindTok : EntryKind → String
  | .file => "F"
  | .directory => "D"
  | .symlink => "S"
  | .special => "P"

private def encEntry (p : List String) (k : EntryKind) (size : Nat) : String :=
  kindTok k ++ ":" ++ encPath p ++ (if size = 0 then "" else "#" ++ toString size)

private def encEntries (triples : List (List String × EntryKind × Nat)) : String :=
  joinSlash (triples.map fun (p, k, size) => encEntry p k size)

private def compUniverse : List String := ["", ".", "..", "a", "x"]

private def pathAlphabet : List String := ["", ".", "..", "a"]

private def shortPaths : List (List String) :=
  [[]] ++ pathAlphabet.map (fun c => [c])

private def pathsUpTo2 : List (List String) :=
  [[]] ++ pathAlphabet.map (fun c => [c]) ++
    pathAlphabet.foldl (fun acc a => acc ++ pathAlphabet.map (fun b => [a, b])) []

private def toTrackedEntries (triples : List (List String × EntryKind × Nat)) : List TrackedEntry :=
  triples.map fun (p, k, _) => { path := p, kind := k }

private def toArchiveEntries (triples : List (List String × EntryKind × Nat)) : List ArchiveEntry :=
  triples.map fun (p, k, size) =>
    { path := p, kind := k, executable := false, size := size, timestamp := 0 }

private def manifestCases : List (String × List (List String × EntryKind × Nat)) :=
  [ ("m-empty", [])
  , ("m-one", [(["a"], .file, 0)])
  , ("m-dir", [(["a"], .directory, 0)])
  , ("m-twofiles", [(["a"], .file, 0), (["b"], .file, 0)])
  , ("m-dirchild", [(["a"], .directory, 0), (["a","b"], .file, 0)])
  , ("m-filedir", [(["a"], .file, 0), (["a","b"], .directory, 0)])
  , ("m-dup", [(["a"], .file, 0), (["a"], .directory, 0)])
  , ("m-dotdir", [(["a"], .directory, 0), (["."], .file, 0)])
  , ("m-traverse", [(["a"], .file, 0), ([".."], .directory, 0)])
  ]

private def entryCases : List (String × (List String × EntryKind × Nat)) :=
  [ ("e-file", (["a"], .file, 0))
  , ("e-dir", (["a"], .directory, 0))
  , ("e-sym", (["a"], .symlink, 1))
  , ("e-special", (["a"], .special, 1))
  , ("e-traverse", (["..","etc","passwd"], .file, 1))
  , ("e-dot", (["."], .file, 0))
  , ("e-dotdot", ([".."], .file, 0))
  , ("e-emptycomp", (["a",""], .file, 0))
  , ("e-empty", ([], .file, 0))
  ]

private def archiveCases : List (String × List (List String × EntryKind × Nat)) :=
  [ ("a-empty", [])
  , ("a-one", [(["a"], .file, 0)])
  , ("a-dir", [(["a"], .directory, 0)])
  , ("a-nested", [(["a"], .directory, 0), (["a","b"], .file, 0)])
  , ("a-twodirs", [(["a"], .directory, 0), (["b"], .directory, 0)])
  , ("a-collide", [(["a"], .file, 0), (["a","b"], .file, 0)])
  , ("a-dup", [(["a"], .file, 0), (["a"], .file, 0)])
  , ("a-dupkinds", [(["a"], .file, 0), (["a"], .directory, 0)])
  , ("a-sym", [(["a"], .symlink, 1)])
  , ("a-traverse", [([".."], .file, 1)])
  , ("a-oversized", [(["a"], .file, 268435457)])
  , ("a-limit-exact", [(["a"], .file, 268435456)])
  ]

private def resourceRows : List (Nat × Nat) :=
  [ (0, 0), (1, 0), (100000, 0), (100001, 0)
  , (0, 268435456), (1, 268435456), (2, 268435456)
  , (0, 268435457), (1, 268435457), (2, 268435457)
  ]

private def cells : List DirectoryState :=
  (List.range 512).map fun i =>
    { securityOk := (i % 2 = 1)
    , directoryAllowed := ((i / 2) % 2 = 1)
    , plaintextPresent := ((i / 4) % 2 = 1)
    , ciphertextPresent := ((i / 8) % 2 = 1)
    , archiveValid := ((i / 16) % 2 = 1)
    , resourceOk := ((i / 32) % 2 = 1)
    , destinationPresent := ((i / 64) % 2 = 1)
    , gitTracked := ((i / 128) % 2 = 1)
    , outputPresent := ((i / 256) % 2 = 1)
    , unpacked := false
    , archiveDigest := 0
    , exportDigest := none }

private def gateBits (s : DirectoryState) : String :=
  bit s.securityOk ++ " " ++ bit s.directoryAllowed ++ " " ++ bit s.plaintextPresent ++ " " ++
  bit s.ciphertextPresent ++ " " ++ bit s.archiveValid ++ " " ++ bit s.resourceOk ++ " " ++
  bit s.destinationPresent ++ " " ++ bit s.gitTracked ++ " " ++ bit s.outputPresent

def main : IO Unit := do
  for c in compUniverse do
    IO.println s!"comp {encComp c} {bit (safeComponent c)}"
  for p in pathsUpTo2 do
    IO.println s!"path {encPath p} {bit (safePath p)}"
  for a in shortPaths do
    for b in shortPaths do
      IO.println s!"prefix {encPath a} {encPath b} {bit (isPrefix a b)}"
  for (name, es) in manifestCases do
    IO.println s!"manifest {name} {bit (validManifest (toTrackedEntries es))}"
  for (name, e) in entryCases do
    IO.println s!"entry {name} {bit (validArchiveEntry { path := e.1, kind := e.2.1, executable := false, size := e.2.2, timestamp := 0 })}"
  for (len, total) in resourceRows do
    IO.println s!"resource {len} {total} {bit (withinLimitsOf len total)}"
  for (name, es) in archiveCases do
    IO.println s!"archive {name} {bit (validArchive (toArchiveEntries es))}"
  for s in cells do
    IO.println s!"hide {gateBits s} {bit (directoryHideAdmissible s)}"
    IO.println s!"reveal {gateBits s} {bit (directoryRevealAdmissible s)}"
    IO.println s!"export {gateBits s} {bit (directoryExportAdmissible s)}"
