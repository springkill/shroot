# OCI Images And Filesystem Views

The image utility accepts a local OCI image layout containing an OCI or
Docker schema-2 Linux ARM64 manifest. It imports layers into a sealed inode store,
creates independent writable instances and invokes the ordinary guest runner.
The native [environment library](library.md) supplies HTTPS registry acquisition,
names and dependency-aware cleanup through these same image owners. No Docker
daemon, Java runtime, host mount or privilege change is required.
This is image execution, not OCI runtime-spec or Docker Engine compatibility.

- [Commands](#commands)
- [Import Boundary](#import-boundary)
- [Sharing And Copy-On-Write](#sharing-and-copy-on-write)
- [Rootfs Archives And Backup](#rootfs-archives-and-backup)
- [Attached Files and Directories](#attached-files-and-directories)
- [Checks](#checks)

## Commands

```sh
shroot import /host/layout /host/image --preserve-ownership
shroot create /host/image /host/instance
shroot inspect /host/instance
shroot format
shroot import-version
shroot prepare /host/instance
shroot run /host/instance -- /bin/sh
shroot run /host/instance --user 1000:1000 -- /bin/sh
shroot run /host/instance --bind /host/project /mnt -- /bin/sh
shroot import /host/layout /host/image2 --preserve-ownership --layers /host/layers
shroot rootfs /host/rootfs.tar.gz /host/rootfs-image
shroot backup /host/instance /host/backup.tar.zst
shroot restore /host/backup.tar.zst /host/restored-instance
```

Destinations must not exist. `--reference TAG` selects an index annotation;
ambiguous or incompatible selections fail. `inspect` returns the image config,
instance/image kind and distinct immutable source directory identities across
all persistent scopes, including retained projections outside the root view.
`format` returns the stable namespace family (17); `inspect` also publishes its
independent `schemaRevision`. `import-version` identifies import semantics (1),
not SQLite schema, journal policy or the runtime build. The named-environment manager
keys prepared images by `import-v1-` plus source identity. Metadata upgrades reuse
the same base and leave existing instance paths and dependency records intact.
Changing import semantics affects new imports only; it never retargets existing
instances. Raw `layer-v1-` bodies and downloaded digest blobs have independent
contracts and do not depend on the namespace schema.
`prepare` performs supported metadata upgrades under exclusive lifetime admission;
ordinary launches and instance creation use that same preparation path. Inspecting
images or scanning applications never initiates upgrades. Resolving a named
environment returns its fixed path without pre-opening SQLite, so it does not
block launch-time preparation or the control of an older running launch.
Formats before 17 and
unknown future revisions are rejected without deletion. See
[storage evolution](inode-store.md#storage-evolution).

Named environments use catalog record format 2: `id` is the stable environment
UUID and `store` is an independent UUID key under `instances/`. Existing format-1
records resolve `store=id` without rewriting records or moving installed data.
New installs and restores allocate independent keys. Both are resource identities,
not native storage revisions. Catalog publication uses the existing synced
temporary-file/atomic-rename protocol; an error after publication does not
authorize deleting the committed store. Older managers reject format 2 instead
of silently selecting a different path. No working-store switch is exposed yet.

`run` combines Entrypoint and Cmd; arguments after `--` replace Cmd.
`exec` requires an explicit command and ignores Entrypoint/Cmd. `login` uses the
selected account's home directory and login shell, or the explicit command after
`--`. HOME, SHELL, USER and LOGNAME derive from `/etc/passwd`; a missing numeric
account falls back to `/` and `/bin/sh` without creating an account. Image Env
overrides account defaults for run/exec, while login selects account defaults;
explicit `--env` values override both. Both use the same
launch parser and supervised execution path as `run`.
`--entrypoint PROGRAM` replaces Entrypoint, including an empty override to clear it.
WorkingDir and Env come from the image; `--cwd` and repeated `--env KEY=VALUE`
override them. PATH lookup uses the same filesystem view as execution, including
explicit attachments. Preserved-ownership images select their configured User,
or guest root if it is empty. `--user NAME|UID[:GROUP|GID]` overrides it using the
same credential model as ordinary guest launches; names and supplementary groups
come from the image's account files. `--user current` retains the executor's IDs.
A mapped-ownership image with nonempty User requires an explicit user override.
The actual host identity remains that of the selected executor. On Android this
may be an app UID or an authorized Shell identity. Kernel permissions and the
host network namespace do not change. `inspect` includes the `guestUsers` policy.
Run, exec and login start the guest with the caller's file-creation mask. The
command itself writes the store with mask zero and explicit modes.
Run, exec and login use the guest's `/etc/hostname`, or a stable instance name
if that file supplies no valid hostname. `--hostname NAME` overrides the guest
name for one launch. If the guest has an `/etc` directory but no `/etc/hosts`,
Shroot seeds an editable file with loopback entries for localhost and the
instance's default name. Existing files and links are left alone. When changing
the hostname, update any corresponding aliases in that file as on ordinary Linux.
Neither the host name nor the host resolver configuration changes.
`--network host|none|bridge|routed` selects native networking, offline operation,
a prepared private IPv4/IPv6 network or guest-managed routed topology. The
default is host. Run, exec and login share this profile without changing host
interfaces. See [network options](networking.md#command-line).

An instance is a normal guest store. Existing shell, PTY and graphical recipes
can use it through `--store`, including their explicit graphics routes and
sealed-helper admission. Closing a launch does not delete its store or volumes;
cancellation uses the existing process-tree guardian. Image configuration does
not create a second launch supervisor or a global current distribution.

`shroot resolver STORE TEXT [--replace]` prepares a bounded `/etc/resolv.conf`
under exclusive writable-store admission. By default it preserves nonempty files
and symlinks. Explicit replacement replaces the symlink itself, not its target.
The caller selects DNS policy; this operation never chooses a resolver implicitly.

`shroot export-tree STORE /GUEST/PATH HOST_DEST` exports a bounded regular-file
tree through the inode API. It skips symlinks, rejects special files and publishes
atomically without replacement (32 MiB, 4096 entries, depth 12). The Android
adapter uses this for XKB data without extracting or guessing the store layout.

## Import Boundary

Each OCI layer is one storage transaction. The importer creates implicit parent
directories only when an intermediate component is missing. It keeps individual
data barriers and flushes the shared backing directory before committing the
layer; batching that directory flush does not make a partial layer visible.

`image_oci.c` selects descriptors, `image_json.c` uses the existing SQLite JSON
parser, `image_io.c` verifies SHA-256 and bounded archive streams, and
`image_layer.c` applies names through the inode API. Libarchive, zlib, Zstandard, liblzma
and the SHA-256-only Mbed TLS component link only into the offline image tool,
not the supervisor or syscall adapter. Sources and licenses are pinned in
`image-dependencies.cmake` and included in installed bundles' license notices.

Descriptor sizes/digests and uncompressed diff_ids are checked before applying
each layer. Private input snapshots prevent a verified source blob being replaced
between hashing and extraction. Tar, gzip and zstd layers are supported. JSON is
bounded to 8 MiB, each blob/uncompressed layer to 64 GiB, and imported content to
64 GiB/2,000,000 entries. Import, shared layers and backup use the same streaming
bounds from `image_io.h`; these are resource ceilings, not preallocated buffers.
Duplicate keys/names, NULs, malformed metadata, unsupported
compression, ambiguous indices and digest failures are errors.
`--blobs DIRECTORY` selects an explicit SHA-256 blob directory instead of the
layout's `blobs/sha256`. This lets the registry adapter supply its verified cache
without hardlinks, symlinks or temporary duplicate downloads. All native digest,
size and diff_id validation remains mandatory.

Archive entries never go through a host disk extractor. Absolute entry names and
`..` components are rejected. Whiteouts and opaque directories remove only lower
names before that layer's entries are applied. Forward hardlinks are resolved
without substituting copies or symlinks; unresolved/cyclic links fail. Resolution
uses an indexed dependency queue, including a missing intermediate symlink alias,
instead of repeatedly scanning the entire link list. Queue priority preserves
the original pass/entry order of metadata application without recursion.
`test_image_layer` checks SQL-work scaling, deep chains and rollback on failure.
Directory metadata is accumulated across layers and applied before publication, so final
restrictive modes do not block later-layer extraction into the private staging
tree. Import runs no image scripts.
Each layer coalesces backing-directory synchronization before its transaction
commits. File data retains individual barriers; a failed final directory barrier
rolls back the layer's names. Rootfs and backup imports use the same owner.

Import requires exactly one ownership policy. `--preserve-ownership` retains
archive UID/GID and permission bits in logical inode metadata, including set-ID
bits, without changing host credentials or making backing files set-ID.
`--map-current-user` explicitly maps ownership to the caller and removes set-ID
bits. Preserved-ownership imports retain POSIX access/default ACLs and
`security.capability` as logical inode metadata. Supported overlay controls and
guest `trusted.*` xattrs also use the shared inode metadata owner. None is
installed as a privileged host attribute or grants Android privileges. Identical
duplicate file-capability encodings are accepted; conflicting values are rejected.
Other xattrs, NFSv4 ACLs and unsupported
special nodes are rejected rather than silently imported with different meaning.
FIFO entries retain their namespace metadata and hardlinks; live streams are
created lazily per instance, never copied from an image. Their declared archive
payload must be empty. See [named pipes](fifos.md) for execution limits.
ACL/capability-bearing inputs require preserved ownership.
Preserved set-ID and file-capability ELF metadata is consumed by the common execution owner, subject
to `nosuid`, no_new_privs, tracing and user-namespace mapping checks. No helper
names are registered by an image recipe. Capability grants obey the guest
bounding/inheritable sets and namespace root-ID scope; Android credentials do not change.

Character/block-device entries retain logical type, major/minor, owners, modes
and hardlinks in regular metadata carriers. They create no native device and
contain no archive payload. Ordinary path, duplicate, ownership and attribute
validation applies; symlink parents resolve only within the image namespace.
Layers, snapshots and backup/restore preserve these entries. The initial native
`/dev` provider still covers image entries unless the guest mounts its own tree.
Supported logical character numbers open explicit Android endpoints with their
real permissions; unsupported devices return ENXIO on data open, not a regular
file substitute. Unavailable native `/dev/console` retains the kernel error.
Interactive terminals use their existing PTY, not an invented system console.

The prepared userspace remains responsible for NSS, DNS and CA certificates.
Image Volumes, ExposedPorts,
Healthcheck and StopSignal do not provision host resources or change supervision.

`image_publish.c` owns private staging and no-replace atomic publication. Failure
before publication removes only that private tree. An fsync failure after rename
leaves the published destination for inspection; it is not permission to retry
or delete it. Imports and backups retain an exclusive lock on their private
`.md-image-<id>` directory until publication or cleanup. A short parent-directory
lock serializes creation with recovery; active writers are never reclaimed.
`shroot recover-staging DIRECTORY` removes only abandoned staging with the
expected name, type, owner and permissions, without following symlinks. Publication
also recovers its parent's abandoned staging before starting new work.
The [C management API](embedding.md#completion-and-cancellation) retains exact
child ownership and explicit cancellation. Process-kill tests do not establish
power-loss recovery.

Before publishing a new image, the importer removes unreachable namespace objects,
private backings and source references left by replacements or whiteouts. This
operates only on its unpublished staging store, never on live instances or their
open-unlinked objects.

## Sharing And Copy-On-Write

An object has a stable logical device/inode and a separate current native
backing. Names and hardlinks refer to the logical object. A sealed image supplies
immutable regular-file backings through source directory FDs; snapshots copy
namespace metadata and directory/symlink objects, not regular file bodies.
Native hardlinks are not required. Source paths and device/inode pairs are
validated when an instance owner opens them.

`--layers DIRECTORY` selects an existing shared layer pool. `image_pool.c` stores
regular-file bodies by verified uncompressed layer digest and archive-entry ordinal.
It publishes each pool atomically, and concurrent imports adopt the winning pool
before retaining its inode identities. A pool has no guest namespace database;
each image contains one final namespace. Runtime lookup uses the object's direct
source descriptor, without walking a chain of image layers. Input blob digests
and diff_ids are still verified on reuse. Pools are trusted immutable local data,
not a security boundary against another process with the same Android authority.

Guest owners, permissions, ACLs and capabilities belong to each image's logical
objects, not the shared native file. Native data permissions are executor-owned.
Equal byte contents do not imply hardlinks: only archive hardlink entries share
a logical object within an image. Reapplying one layer while an old alias remains
uses private storage for the new object rather than merging those independent
inodes. Writable instances retain the same copy-up path for pooled and ordinary
image sources. No kernel OverlayFS, FUSE, mount or native hardlink is required.

The first mutable open/reopen promotes the logical object under the store's
normal transaction gate. Data, supported xattrs, mode and timestamps are copied
to a private staging file, synced and closed before publication into the watched
object directory. FICLONE is optional; unsupported or denied cloning uses bounded
buffered IO. All aliases switch together. Subsequent read/write/mmap and locking
use native descriptors without per-byte mediation.

Already-open readonly descriptors retain their lower contents; newly opened
descriptors see the upper backing. Descriptor identity lookup recognizes both.
Writable promotion requires actual read access to the lower data: unreadable
lower files are not temporarily chmodded, impersonated or treated as empty.
Internal copy-up IO does not synthesize application modification events.
Logical watch subscriptions follow the object across promotion.

Image directories must remain at their recorded locations while instances depend
on them. `inspect` exposes dependencies; the native utility does not perform
automatic image deletion or live object GC. The native library owns persistent
dependency checks for its resources. Removing an instance after its
launches stop does not remove its image or attached host files and directories. The caller
must not edit sealed backing files outside the runtime. Sharing is not a security
boundary: lower descriptors can share kernel locks and native observation effects.

The library refuses explicit removal of a store selected by another environment
or referenced by another managed store, even when every launch has stopped.
Prune reads all managed instance/image dependencies before planning any new
store deletion, retains the transitive closure of catalog roots, and removes
unreferenced dependents before their sources. An unreadable dependency or a cycle
in the proposed removals aborts planning; a busy native removal aborts execution.
Only then can unused layer pools be removed. Completed-removal tombstones and
abandoned staging retain their separate recovery protocol. External unmanaged
dependents are not discoverable by the library and remain the caller's responsibility.

Each open store retains a shared lifetime lock on its root, separately from the
short namespace transaction lock. Source directories retain their own parent-root
leases. Exclusive offline maintenance fails with EBUSY while an owner retains the
store. These leases protect cooperating live operations; they do not replace a
persistent image-dependency catalog or prevent external filesystem deletion.
`maintain STORE` collects unused projections. In an idle writable store it
retires objects no longer reachable from the root and then removes untracked
local backings. It preserves shared sources, sealed catalogues and allocation reserves.
Ordinary store admission and guest IO do not run this scan.
`remove STORE` and `remove-layer LAYER` are exclusive offline operations. Their
caller must first verify persistent dependents. A successful admission renames
the resource to a deterministic private tombstone before deleting it; repeating
the original removal completes an interrupted tombstone without requiring a
still-valid SQLite database. A conflicting name or live owner is an error.

## Rootfs Archives And Backup

`rootfs` imports an uncompressed, gzip, zstd or XZ tar through the same bounded inode importer,
with preserved guest ownership and no OCI whiteout interpretation. It creates a
sealed image whose default command is `/bin/sh`. It runs no installation scripts.
XZ is decoded in process with a 128 MiB decoder memory limit; no external tool or
intermediate tar is required. `shroot rootfs-formats` lists the supported formats.
Archive input is copied into a private bounded
snapshot before parsing; observed source mutation rejects publication.

`backup` requires exclusive store ownership. It writes a zstd-compressed OCI image archive with a
single flattened PAX tar layer. The archive includes lower file bodies and the
image launch configuration; it carries no references to host stores. Load it
with `docker load -i FILE.tar.zst` (untagged; Docker prints its image ID).
The Docker path index and OCI index reference the same config and layer bytes.

`restore` creates a writable store with no lower dependencies. On a Shroot
snapshot, manifest annotations `io.github.mekhontsev.shroot.snapshot="1"` and
`io.github.mekhontsev.shroot.guest-users="0"|"1"` select literal filenames and
restore the saved launch policy. Unmarked OCI images use ordinary layer and
whiteout semantics. Shroot restores a user's literal `.wh.*` files; OCI
consumers reserve those names for deletions and cannot reproduce them as files.
Moving a snapshot between executors does not remap its guest UID/GID numbers.

The layer preserves guest names, hardlinks, symlinks, FIFOs, device numbers,
mode, UID/GID, POSIX ACLs, file capabilities, supported guest xattrs and
atime/mtime. ACLs are carried as Linux xattrs independently of tar mode.
Native Android SELinux labels are not exported; unsupported native xattrs
fail rather than being silently lost. Allow scratch space for the uncompressed
layer during backup and restore.

Backup is filesystem data, not a process checkpoint. Sockets are omitted with
their paths reported; running processes, FIFO streams, open descriptors and
launch-local attachments are not saved. Restore creates new backing and
logical inode identities; ctime and sparse-allocation layout are not preserved.
Output publication does not replace an existing archive. The source store and its
immutable dependencies must not be modified through external tools during export.

## Attached Files and Directories

`struct md_filesystem` is the namespace owner's explicit composition of its
inode store, sealed executable catalogue and the requesting task's mount view.
Both direct USER_NOTIF requests and task-affine RPC use `md_fs_execute`. The empty
attachment case goes directly to the inode engine. No mount policy enters the inode database.

`--bind HOST GUEST` and `--bind-ro HOST GUEST` belong to one launch. Source and
target must both be directories or both be regular files. A file bind pins the
source object: writes to it are visible immediately; replacing its pathname by
rename does not retarget the mount. To follow such replacements, attach the
parent directory instead. The source's final component cannot be a symlink.
Guest targets `/` and paths in `/dev`, `/proc` and `/sys` are reserved, with the
explicit exception below. Nested targets are resolved in declaration order, with the
parent before its children. Each mount retains a source, a covered dentry, its
parent mount, a stable launch-local ID and its own readonly policy. Both endpoints
are retained by descriptors. Component
resolution handles guest/native symlinks, dirfds, `..` across the boundary and
openat2 scopes. Cross-view link/rename returns EXDEV; removing a mount root is
EBUSY. Native permission/SELinux failures remain failures.

`--bind-create HOST GUEST` and `--bind-ro-create HOST GUEST` additionally create
an absent guest mountpoint of the source's type under an existing parent. The latter is read-only
from its first publication. Neither option creates or broadens access to the
host source; an existing target of the wrong type remains an error. The C API
exposes these as `SHROOT_BIND_CREATE` and `SHROOT_BIND_READONLY_CREATE`.

To supply host-collected statistics to programs that open standard Linux paths,
attach regular files to the exact guest targets `/proc/stat`, `/proc/vmstat`,
`/proc/loadavg` or `/proc/uptime`, for example
`shroot login debian --bind-ro "$PREFIX/tmp/android-proc/stat" /proc/stat`.
These mounts are always read-only, nodev, nosuid and noexec, even with `--bind`.
They do not change host procfs or expose any other host data. The producer owns
the file format and must update the bound object in place.

`--bind-store-ro HOST_STORE GUEST` uses the same mount topology and readonly
policy for another admitted inode store. It retains that store's lifetime and
dependency leases; the existing mounted-store cache supplies scoped database
connections. It neither exposes the backing metadata directory nor copies data.
Startup and named-user resolution use that same cache, and failed attachment
construction releases every pending source and lease. No storage-format change
or additional ordinary syscall path is involved.

An open descriptor into a covered directory retains that directory; it does not
silently switch to the covering mount. Renaming a native mountpoint preserves
the parent/child topology. Mount-table output and statx use the same IDs. Guest
chroot can select a directory inside an attachment without discarding readonly
policy, and clips mount-table paths to that selected root.

Overlapping native sources and covering an already attached subtree are rejected.
The engine keys native object IDs by mount, device and inode; explicit origins
preserve alias-specific policy. Unannotated descriptors fail when lookup reveals
multiple mounts. General alias admission still requires complete descriptor
provenance, not a guessed native inode match.
The initial tree is built at launch and retained by task resources independently
of CLONE_FS. Its objects and native mount-ID map follow that view's lifetime,
not the worker's current request. The worker constructs unpublished copies with
independent IDs, policy and rebased roots for guest mount namespaces. Guest
clone, unshare and setns use the same retained view and publication contracts.
See [process resources](process-resources.md) for ownership and publication boundaries.

Native metadata identity is retained across rename/unlink. Readonly policy also
applies to descriptor-based metadata changes and writable reopens, not just
pathname creation. Guest root cannot bypass host access checks or readonly policy.
Ownership on attached host paths remains native, not stored as guest inode metadata.
Open files keep kernel offsets/data ownership; retained
O_PATH references do not hold extra writable descriptions or file locks. Native
directory reads share the publish-before-cursor-commit contract. Watches use the
existing native-event path rather than a second watcher system.

The view allows at most 4096 mount slots and 65,536 retained native identities.
Launch attachments and guest-created mounts use the same namespace bound.
Stable mount arrays reserve virtual address space; only touched slots consume
physical pages. Topology drafts and graph manifests keep work proportional to
the populated tree, without scanning or allocating the limit on ordinary IO.
Detached mounts occupy their slots until retained descriptions and children
release them. Exhaustion returns ENOSPC; it does not discard a live mount.
Final release closes the view after its worker, tasks, registry and requests
have relinquished their references; capacity exhaustion is explicit.
Pathname socket creation/address translation in an attached directory is not
implemented. Existing guest-store sockets and explicit graphics routes remain
separate supported paths. Native host hardlinks require the host's permission;
the inode store's logical hardlink emulation does not apply to host volumes.
Guest mount operations, logical OverlayFS and the supported proc/devpts/sysfs,
mqueue and cgroup providers compose into this same namespace-owned view.
They do not grant native Android mount authority or filesystem confinement.
Shared mount propagation uses the common peer/slave topology. Foreign graph
views still need complete master retirement after the last peer disappears.
FUSE remains unsupported.

## Checks

`tests/test_library.py`, `tests/test_registry.py` and
`tests/test_client_runtime.py` exercise the native catalog, HTTPS registry and
public API/CLI independently of an APK. They cover names, dependency cleanup,
locking, redirect credentials, TLS validation, digest failures, cancellation,
execution and backup/restore using disposable local inputs.

The optional [MagicDesk CLI fixture](https://github.com/mekhontsev/magicdesk/blob/develop/tests/shroot/test_environment_cli.py) exercises the installed APK's
named CLI through actual UID 2000: public Alpine/Debian pulls, independent stores,
run/exec/login, writable/readonly directory attachments, portable backup/restore
and dependency-aware prune followed by execution of the independent restore.
A real guest HTTP request retains an active store while removal and backup must
return EBUSY; both become available after that process exits.
This integration workflow needs no Termux execution or Desktop session.

`test_environment_workflows.py` extends this to account login, fresh APT/APK
GUI package installation, independent concurrent operations, helper-owned file
exchange, X11/Wayland editing and clipboard, and relaunch after backup, deletion
and restoration. It uses the installed APK and ordinary Start recipes under
actual UID 2000; its virtual display has no Desktop session or HOME lease.

`test_oci.py` covers codecs, metadata, whiteouts, links, malformed inputs,
digest failures, concurrent shared-layer publication, independent equal files,
repeated-layer aliases, unreachable-source cleanup and self-contained backup.
`test_snapshot.c` covers sharing, promotion,
hardlink aliases, retained FDs, mmap and file watches. `test_mounts.c` checks
cross-boundary resolution, readonly retained FDs, cursor publication, nested
topology, parent IDs, covered descriptors and roots inside native attachments.
`test_oci_runtime.py` imports real Alpine and Debian OCI layouts and runs both
through the production guest runtime under actual UID 2000, without Desktop.
It reimports into the same layer pool, checks independent modifications and
launches restored userspace without lower dependencies. Reports retain image
digests, command output and the selected device/build.

`test_oci_services.py` exercises stock ARM64 application images through
the selected UID 2000 shell service. It runs image entrypoints and checks loopback
network requests, shutdown and persistent data across separate launches. Service
log events establish readiness; timeouts fail the check. This suite exposes
application requirements beyond base-image shell execution. Passed workflows:

- Nginx 1.30.5 Alpine: default entrypoint, `/dev/stderr` logging, HTTP and
  graceful worker/master shutdown.
- Redis 7.4.11 bookworm: default root entrypoint including setpriv's capability
  sequence, PING, SET/GET, SAVE, shutdown and saved-data reload.
- PostgreSQL 17.11 Alpine 3.23: stock initdb/entrypoint, System V shared memory,
  SQL writes, shutdown and data readback after restart.
- Python 3.13.15 Alpine 3.23: spawned process pool, POSIX shared memory across
  processes, SQLite persistence and HTTP.
- Node 22.23.3 bookworm: worker threads, child exec, file persistence,
  fs.watch and HTTP.
- Apache 2.4.68 trixie: event workers, repeated HTTP requests and graceful stop.
- Memcached 1.6.45 Alpine 3.24: configured non-root image user, TCP set/get,
  atomic increment, deletion and protocol shutdown.
- Eclipse Temurin 21 noble: source compilation, worker threads, mapped-file
  persistence, child process, WatchService and HTTP across independent launches.
- Caddy 2.11.4 Alpine: original file-capability metadata, HTTP serving and
  shutdown through its local admin endpoint.
- MariaDB 11.8.9 noble: stock entrypoint, user/database setup, InnoDB with native
  O_DIRECT, SQL writes and readback after restart using the instance hostname.
- PHP 8.5.11 Alpine: SQLite WAL, commit/rollback, persistence, subprocess locks
  and compression; Ruby 3.4.11 trixie: threads, fork/exec, persistent JSON and HTTP.
- .NET SDK 10.0 Alpine: C# compilation/JIT, async IO, mapped-file persistence,
  subprocesses, filesystem watching and TCP across separate launches.

`test_distribution_runtime.py` covers signed Ubuntu 24.04 APT and CentOS Stream
10 DNF installation/reinstallation, accounts, non-root permission denial,
session D-Bus and a Python multiprocess service. The Arch Linux ARM fixture uses
an unchanged signature-verified official rootfs archive wrapped as an OCI layer;
its imported POSIX ACLs remain visible through getfacl. Package checks explicitly
own and terminate any GnuPG agents; launch completion never abandons descendants.
DNS configuration belongs to the private test instance, not the runtime.
Arch's base userspace and ACL import pass. `test_arch_runtime.py` checks unchanged
pacman 7.1 configuration, the stock `alpm` account transition, actual Landlock
filesystem restrictions and package database synchronization without a sandbox
opt-out. The guest ABI 1 filesystem policy runs independently of the host's
Landlock support; the native UID 2000 control returns ENOSYS on this device.
The restriction fixture also runs on an unprivileged reference Linux VM.
`--install-package` additionally installs, runs and removes `tree`, retaining an
already-installed copy. This is not a full rolling-system upgrade certification.
The fixture's explicit `--arch-without-landlock` disables only pacman's filesystem
sandbox, preserving its syscall filtering and signature policy. With this opt-out,
package installation/reinstallation, account permissions, session D-Bus and Python
SQLite/multiprocess/shared-memory/HTTP workflows pass. Systemd hooks attempting to
change Android device ownership still receive real permission denials; no systemd
instance is booted. Full kernel/initramfs upgrade completion is not established.

Mount identity comes from one launch-local filesystem view: inode root, guest SHM,
native attachments and exposed native mounts share statx and proc mount tables.
Mount IDs are not kernel-global unique IDs. Optional mount lookup does not add a
canonical-path walk to ordinary stat/fstat. Directory FD metadata, empty-path
readlink and reopening with O_NOCTTY/O_NOATIME use ordinary descriptor contracts,
not package-specific rules.
OCI launch and inspection read configuration and image properties under the same
store admission gate as namespace operations. Inspection releases that gate before
writing its result to stdout; a slow reader cannot hold a filesystem transaction.

The Gentoo ARM64 OpenRC stage3 checks use an independently signature- and
SHA-512-verified official archive. The OCI wrapper preserves tar contents; the
production importer preserves `/dev/console` and `/dev/null` as logical metadata,
covered by native `/dev` at execution unless the guest replaces that mount.
The prepared userspace passes GCC compilation, pthreads, fork/exec and file IO,
and runs Python and Portage's information command. `emerge-webrsync` downloads
the repository snapshot and successfully verifies its OpenPGP signature with
stock gemato. Full repository extraction did not complete within the fixture's
900-second bound, so source-package build/install/remove is not a pass. Portage's
default sandbox FEATURES remain unchanged and their build-time behavior is not
yet established by this check.

Ubuntu Mousepad is checked through both graphical protocols with keyboard input,
save/readback and clean exit. `test_qemu_runtime.py` runs a freestanding x86-64
ELF under the distribution's QEMU user-mode emulator, checking file data,
fork/wait and status. It does not test KVM or full-system emulation.

`test_development_runtime.py` installs stock Debian trixie GCC/G++ and GDB,
compiles/runs C and C++ programs with a shared library, worker thread and file
IO, then separately tests a debugger breakpoint, stepping and backtrace.
Stock Ubuntu GCC/G++ and GDB 15.1 additionally pass live breakpoints, source steps,
locals, backtrace, thread events, signal delivery, fork detach and child exec.
The supervisor owns [nested debugging](debugging.md), separately from kernel
ptrace ownership. The supported request set and untested lifecycle cases remain explicit.

`test_qemu_docker.py` boots the official Alpine ARM64 virtual-machine kernel and
initramfs with Ubuntu QEMU 8.2.2 TCG under actual UID 2000. Inside that VM, Docker
Engine pulls/runs Alpine, verifies a volume across two containers and shuts down.
This is full-system software emulation with its own Linux kernel, not KVM and not
Docker Engine directly on Android. Ports and bootstrap resources remain loopback-only.

`prepare_astra_userspace.py` and `test_astra_userspace.py` exercise a minimal ARM64
userspace assembled from Astra's official 4.7_arm repository: glibc, shell,
fork/exec, hardlinks, archive/compression round trips and core utilities. Repository
Release/Packages/package SHA-256 checks over HTTPS establish consistency; a pinned
release-signing key is not yet configured. This is not full-OS or security-feature
certification. The installed base-files identifies itself as Orel 2.13.1.

The ARM64 netshoot image passes proc network tables, address/route inspection and
listening-socket inspection through ss's proc fallback. NETLINK_SOCK_DIAG remains
denied on the test device. Actual shell policy permits observations denied to the
ordinary Termux UID; this does not grant CAP_NET_ADMIN, raw sockets or firewall control.

These observations are from the RM11/API 36 device identified in
[guest coverage](tests/validation-matrix.md), not cross-device guarantees.
`test_service_runtime.c` checks descriptor reopening and path identity, native
O_DIRECT, capability/securebits transitions, file capabilities, POSIX ACLs,
initial stack boundaries, protected copies, application seccomp precedence and
the [shared-memory contract](shared-memory.md). Passing a suite
with staged native helpers does not establish APK packaging; `--build` records
that distinction and verifies uploaded binary hashes in its report.

The image format contract is [OCI image-spec](https://github.com/opencontainers/image-spec).
