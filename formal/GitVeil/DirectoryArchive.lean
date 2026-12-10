import GitVeil.SecurityModel

/-!
# Directory archive security model

This model specifies git-veil's directory-secret contracts. It is an
abstract transition model, not a proof of the Rust tar/gzip parser, Git,
filesystem races, or operating-system rename and shred behavior. Paths are
component lists, so absolute paths and separators are outside the accepted
representation. The concrete archive format is deterministic tar.gz.
-/

namespace GitVeil.SecurityModel

/-- Entry kinds accepted or rejected by the directory model. -/
inductive EntryKind where
  | file | directory | symlink | special
  deriving Repr, DecidableEq, BEq

/-- A typed manifest entry. A missing kind is normalized to file. -/
structure TrackedEntry where
  path : List String
  kind : EntryKind
  deriving Repr, DecidableEq

def kindOrFile (kind : Option EntryKind) : EntryKind := kind.getD .file

theorem missing_kind_defaults_to_file : kindOrFile none = .file := rfl

/-- Archive paths are non-empty components other than `.` and `..`. -/
def safeComponent (component : String) : Bool :=
  component != "" && component != "." && component != ".."

def safePath (path : List String) : Bool := path.all safeComponent

/-- Lexical prefix, used for both overlap and containment statements. -/
def isPrefix : List String → List String → Bool
  | [], _ => true
  | _ :: _, [] => false
  | a :: as, b :: bs => a == b && isPrefix as bs

theorem prefix_of_append (root path : List String) :
    isPrefix root (root ++ path) = true := by
  induction root with
  | nil => simp [isPrefix]
  | cons _ _ ih => simp [isPrefix, ih]

/-- Manifest uniqueness and non-overlap. -/
def pathAbsent (path : List String) : List TrackedEntry → Bool
  | [] => true
  | e :: es => e.path != path && pathAbsent path es

def uniqueManifestPaths : List TrackedEntry → Bool
  | [] => true
  | e :: es => pathAbsent e.path es && uniqueManifestPaths es

def noOverlapWith (path : List String) : List TrackedEntry → Bool
  | [] => true
  | e :: es =>
      !isPrefix path e.path && !isPrefix e.path path && noOverlapWith path es

def noManifestOverlap : List TrackedEntry → Bool
  | [] => true
  | e :: es => noOverlapWith e.path es && noManifestOverlap es

def validManifest (entries : List TrackedEntry) : Bool :=
  uniqueManifestPaths entries && noManifestOverlap entries

def duplicateManifest : List TrackedEntry :=
  [ { path := ["a"], kind := .file }
  , { path := ["a"], kind := .directory } ]

def overlappingManifest : List TrackedEntry :=
  [ { path := ["a"], kind := .file }
  , { path := ["a", "b"], kind := .directory } ]

theorem duplicate_manifest_is_rejected : validManifest duplicateManifest = false := by
  decide

theorem overlapping_manifest_is_rejected : validManifest overlappingManifest = false := by
  decide

/-- One normalized archive entry. `size` is uncompressed content bytes. -/
structure ArchiveEntry where
  path : List String
  kind : EntryKind
  executable : Bool
  size : Nat
  timestamp : Nat
  deriving Repr, DecidableEq

def validArchiveEntry (entry : ArchiveEntry) : Bool :=
  safePath entry.path && (entry.kind == .file || entry.kind == .directory)

def totalUncompressedSize (entries : List ArchiveEntry) : Nat :=
  entries.foldl (fun total entry => total + entry.size) 0

def maxArchiveEntries : Nat := 100000
def maxArchiveBytes : Nat := 268435456

def withinResourceLimits (entries : List ArchiveEntry) : Bool :=
  entries.length <= maxArchiveEntries && totalUncompressedSize entries <= maxArchiveBytes

/-- Length and total-content limits, lifted to plain numbers. The Rust
correspondence table mirrors this as `within_archive_resource_limits`;
this theorem ties it to `withinResourceLimits` on real entry lists. -/
def withinLimitsOf (len total : Nat) : Bool :=
  len <= maxArchiveEntries && total <= maxArchiveBytes

theorem within_limits_of_matches_list (entries : List ArchiveEntry) :
    withinLimitsOf entries.length (totalUncompressedSize entries) = withinResourceLimits entries := by
  simp [withinLimitsOf, withinResourceLimits]

def archivePathAbsent (path : List String) : List ArchiveEntry → Bool
  | [] => true
  | e :: es => e.path != path && archivePathAbsent path es

def uniqueArchivePaths : List ArchiveEntry → Bool
  | [] => true
  | e :: es => archivePathAbsent e.path es && uniqueArchivePaths es

/-- A file may not be a path prefix of another entry. Directory ancestors are
required for nested content and are not collisions. -/
def fileCollisionWith (path : List String) (kind : EntryKind) : List ArchiveEntry → Bool
  | [] => false
  | e :: es =>
      (path != e.path &&
        ((isPrefix path e.path && kind == .file) ||
          (isPrefix e.path path && e.kind == .file))) ||
      fileCollisionWith path kind es

def noFilePrefixCollisions : List ArchiveEntry → Bool
  | [] => true
  | e :: es => !fileCollisionWith e.path e.kind es && noFilePrefixCollisions es

def validArchive (entries : List ArchiveEntry) : Bool :=
  withinResourceLimits entries &&
    (entries.all validArchiveEntry && uniqueArchivePaths entries && noFilePrefixCollisions entries)

def traversalEntry : ArchiveEntry :=
  { path := ["..", "etc", "passwd"], kind := .file, executable := false, size := 1, timestamp := 0 }

def symlinkEntry : ArchiveEntry :=
  { path := ["link"], kind := .symlink, executable := false, size := 1, timestamp := 0 }

def oversizedEntry : ArchiveEntry :=
  { path := ["large"], kind := .file, executable := false, size := maxArchiveBytes + 1, timestamp := 0 }

def collidingArchive : List ArchiveEntry :=
  [ { path := ["a"], kind := .file, executable := false, size := 1, timestamp := 0 }
  , { path := ["a", "b"], kind := .file, executable := false, size := 1, timestamp := 0 } ]

theorem traversal_is_rejected : validArchive [traversalEntry] = false := by
  decide

theorem symlink_is_rejected : validArchive [symlinkEntry] = false := by
  decide

theorem oversized_archive_is_rejected : validArchive [oversizedEntry] = false := by
  decide

theorem file_prefix_collision_is_rejected : validArchive collidingArchive = false := by
  decide

theorem accepted_entry_has_safe_path (entry : ArchiveEntry)
    (h : validArchiveEntry entry = true) : safePath entry.path = true := by
  simp [validArchiveEntry] at h
  exact h.1

/-- Every accepted entry is beneath the staging root after path joining. -/
theorem accepted_entry_is_contained (root : List String) (entry : ArchiveEntry)
    (_h : validArchiveEntry entry = true) :
    isPrefix root (root ++ entry.path) = true := by
  exact prefix_of_append root entry.path

/-- Canonical packing normalizes timestamps. Sorting is an input invariant of
normalized trees; the pure pack function preserves their canonical order. -/
def canonicalEntry (entry : ArchiveEntry) : ArchiveEntry :=
  { entry with timestamp := 0 }

def pack (entries : List ArchiveEntry) : List ArchiveEntry :=
  entries.map canonicalEntry

theorem equal_normalized_trees_have_equal_archives (left right : List ArchiveEntry)
    (h : left = right) : pack left = pack right := by
  rw [h]

theorem canonical_packing_is_idempotent (entries : List ArchiveEntry) :
    pack (pack entries) = pack entries := by
  simp [pack, canonicalEntry]

/-- State used by the directory hide, reveal, and export transitions. -/
structure DirectoryState where
  securityOk : Bool
  directoryAllowed : Bool
  plaintextPresent : Bool
  ciphertextPresent : Bool
  archiveValid : Bool
  resourceOk : Bool
  destinationPresent : Bool
  gitTracked : Bool
  outputPresent : Bool
  unpacked : Bool
  archiveDigest : Nat
  exportDigest : Option Nat
  deriving Repr, DecidableEq

def directoryHideAdmissible (state : DirectoryState) : Bool :=
  state.securityOk && state.directoryAllowed && state.plaintextPresent &&
    state.archiveValid && state.resourceOk

def directoryHideStep (state : DirectoryState) : DirectoryState :=
  if directoryHideAdmissible state then { state with ciphertextPresent := true } else state

def directoryShredStep (state : DirectoryState) : DirectoryState :=
  if state.ciphertextPresent then { state with plaintextPresent := false } else state

def directoryRevealAdmissible (state : DirectoryState) : Bool :=
  state.securityOk && state.ciphertextPresent && state.archiveValid && state.resourceOk &&
    !state.destinationPresent && !state.gitTracked

def directoryRevealStep (state : DirectoryState) : DirectoryState :=
  if directoryRevealAdmissible state then
    { state with destinationPresent := true, plaintextPresent := true, unpacked := true }
  else state

def directoryExportAdmissible (state : DirectoryState) : Bool :=
  state.securityOk && state.ciphertextPresent && state.archiveValid && state.resourceOk &&
    !state.outputPresent

def directoryExportStep (state : DirectoryState) : DirectoryState :=
  if directoryExportAdmissible state then
    { state with outputPresent := true, exportDigest := some state.archiveDigest }
  else state

theorem security_gate_dominates_directory_commands (state : DirectoryState)
    (h : state.securityOk = false) :
    directoryHideAdmissible state = false ∧ directoryRevealAdmissible state = false ∧
      directoryExportAdmissible state = false := by
  simp [directoryHideAdmissible, directoryRevealAdmissible, directoryExportAdmissible, h]

/-- An established ciphertext does not replace directory-specific consent. -/
theorem established_ciphertext_does_not_bypass_directory_allowance (state : DirectoryState)
    (h : state.directoryAllowed = false) : directoryHideAdmissible state = false := by
  simp [directoryHideAdmissible, h]

theorem refused_hide_preserves_state (state : DirectoryState)
    (h : directoryHideAdmissible state = false) : directoryHideStep state = state := by
  simp [directoryHideStep, h]

theorem resource_refusal_preserves_hide (state : DirectoryState)
    (h : state.resourceOk = false) : directoryHideStep state = state := by
  simp [directoryHideStep, directoryHideAdmissible, h]

theorem reveal_collision_preserves_state (state : DirectoryState)
    (h : state.destinationPresent = true) : directoryRevealStep state = state := by
  simp [directoryRevealStep, directoryRevealAdmissible, h]

theorem git_tracked_reveal_preserves_state (state : DirectoryState)
    (h : state.gitTracked = true) : directoryRevealStep state = state := by
  simp [directoryRevealStep, directoryRevealAdmissible, h]

theorem invalid_archive_preserves_reveal (state : DirectoryState)
    (h : state.archiveValid = false) : directoryRevealStep state = state := by
  simp [directoryRevealStep, directoryRevealAdmissible, h]

theorem invalid_archive_preserves_export (state : DirectoryState)
    (h : state.archiveValid = false) : directoryExportStep state = state := by
  simp [directoryExportStep, directoryExportAdmissible, h]

theorem resource_refusal_preserves_reveal (state : DirectoryState)
    (h : state.resourceOk = false) : directoryRevealStep state = state := by
  simp [directoryRevealStep, directoryRevealAdmissible, h]

theorem resource_refusal_preserves_export (state : DirectoryState)
    (h : state.resourceOk = false) : directoryExportStep state = state := by
  simp [directoryExportStep, directoryExportAdmissible, h]

theorem existing_export_destination_preserves_state (state : DirectoryState)
    (h : state.outputPresent = true) : directoryExportStep state = state := by
  simp [directoryExportStep, directoryExportAdmissible, h]

theorem hide_establishes_ciphertext_before_shred (state : DirectoryState)
    (h : directoryHideAdmissible state = true) : (directoryHideStep state).ciphertextPresent = true := by
  simp [directoryHideStep, h]

theorem shred_without_ciphertext_preserves_state (state : DirectoryState)
    (h : state.ciphertextPresent = false) : directoryShredStep state = state := by
  simp [directoryShredStep, h]

theorem export_writes_exact_archive_digest (state : DirectoryState)
    (h : directoryExportAdmissible state = true) :
    (directoryExportStep state).exportDigest = some state.archiveDigest := by
  simp [directoryExportStep, h]

theorem export_never_unpacks (state : DirectoryState) :
    (directoryExportStep state).unpacked = state.unpacked := by
  unfold directoryExportStep
  split <;> rfl

end GitVeil.SecurityModel
