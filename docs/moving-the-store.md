# Moving the Store

The store is one encrypted file ([ADR-002](adr/002-encrypted-store.md)): every host, credential, key and pinned host key is inside it, and nothing machine-specific is. Copying that file is all it takes to use the same hosts on another computer (#20).

## Export

`Store::export` writes a copy of the store file, as last saved, to a path the person picks. It works while the store is locked, since the copy stays encrypted. The copy is `0600` and written atomically. It refuses the store's own path and its own files (`.previous`, `.lock`), so an export never replaces the live store.

The copy is a separate store from then on: nothing syncs, and changes on either machine stay there. The window says so when exporting (#19). Both copies keep the same store id, so a machine that already opened a newer epoch of the store refuses an older copy until the person chooses Open Anyway ([ADR-002](adr/002-encrypted-store.md)).

## Open Store

On the other computer the person picks the copied file with Open Store, on the first screen or in Settings. SSHable opens it with `Store::open` and remembers the path in `settings.json` (`store`, an absolute path; unset means the default `store.sshable`, in the folders below). `Settings::store_path` returns the file to open at start.

The copy unlocks with the same password. [Security keys](security-keys.md) work on any machine, because the unlock comes from the key itself. Hosts do not ask for trust again: their accepted host keys are in the file.

## Stays on Each Machine

| Kept outside the file | Linux | macOS |
| --- | --- | --- |
| Control path pattern, `whileLocked`, the idle lock, which hosts are turned on, the store's path | `settings.json` under `$XDG_CONFIG_HOME/sshable/` | `settings.json` under `~/Library/Application Support/SSHable/` |
| The newest epoch seen of each store, for the rollback check | `seen.json` under `$XDG_STATE_HOME/sshable/` | `seen.json` in the same folder |
| Broker, agent and test sockets | `$XDG_RUNTIME_DIR/sshable` | `~/.ssh/sshable` |

The default store is `$XDG_DATA_HOME/sshable/store.sshable` on Linux and `~/Library/Application Support/SSHable/store.sshable` on macOS. The file is the same on both, so a copy moves between them.

## Tests

`packages/native/src/store/tests.rs` exports a store, opens the copy with other data and state folders, and checks that it holds the hosts with their host keys, no path of the first machine, and none of the first machine's later changes. `an_exported_store_connects_on_another_machine` in `apps/dca/tests/connect.rs` does the same against the test `sshd` and enables the moved host with the host key pinned before the export.

## If another program replaces the store

On the next unlock, SSHable reads the file currently on disk and checks its epoch as usual. If the file was replaced, SSHable closes connections belonging to the previous version. While the store is open, SSHable checks for changes before saving. If the file changed, use **Export Store** in Settings to save the open version to another location. Then use **Open Store** to open the replacement.

A synced folder can contain changes from another machine. SSHable cannot merge those changes with the open version. Close the store before letting another program update its file.

## If the Store Is Damaged

Choose **Open Previous Copy** when SSHable offers one. The window shows the copy's saved date and epoch. Unlocking the selected copy restores it and keeps the damaged file beside the store with a `.damaged-` suffix. If a credential fails, neither the primary nor the previous copy is replaced.

The restored copy may have older credentials or trusted host keys. Choose it only if you trust it.
