import { open, lstat, realpath } from "node:fs/promises";
import { dirname, isAbsolute, resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const refused = () => new Error("credential_file_refused");

async function windowsAcl(path: string): Promise<void> {
  // Only a base64 path enters this metadata-only script; never a credential.
  const encoded = Buffer.from(path, "utf8").toString("base64");
  const script = `$ErrorActionPreference='Stop'; $p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}')); $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; foreach($x in @($p,[IO.Path]::GetDirectoryName($p))){ $attributes=[IO.File]::GetAttributes($x); if(($attributes -band [IO.FileAttributes]::ReparsePoint)-ne 0){exit 1}; if(($attributes -band [IO.FileAttributes]::Directory)-ne 0){$a=[IO.Directory]::GetAccessControl($x)}else{$a=[IO.File]::GetAccessControl($x)}; if($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $sid -or !$a.AreAccessRulesProtected){exit 1}; $r=@($a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])); if($r.Count-ne 1 -or $r[0].IdentityReference.Value-ne $sid -or $r[0].AccessControlType-ne 'Allow' -or $r[0].IsInherited){exit 1} };`;
  await promisify(execFile)("powershell.exe", ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(script, "utf16le").toString("base64")], { timeout: 10_000, windowsHide: true, maxBuffer: 1024 });
}

export async function readProtectedFile(path: string): Promise<string> {
  try {
    if (!isAbsolute(path) || path.split(/[\\/]/).some(part => part === "." || part === "..")) throw refused();
    path = resolve(path);
    const parent = dirname(path);
    const [before, directory] = await Promise.all([lstat(path), lstat(parent)]);
    if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1 || before.size > 65536 || !directory.isDirectory() || directory.isSymbolicLink()) throw refused();
    const canonical = await realpath(path);
    if (process.platform === "win32") {
      if (canonical.toLowerCase() !== path.toLowerCase()) throw refused();
      await windowsAcl(path);
    } else {
      if (canonical !== path || before.uid !== process.getuid?.() || directory.uid !== process.getuid?.() || (before.mode & 0o077) !== 0 || (directory.mode & 0o077) !== 0) throw refused();
    }
    const file = await open(path, "r");
    try {
      const actual = await file.stat();
      if (!actual.isFile() || actual.dev !== before.dev || actual.ino !== before.ino || actual.nlink !== 1 || actual.size > 65536) throw refused();
      const bytes = Buffer.alloc(65537);
      const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
      if (bytesRead > 65536 || bytesRead !== actual.size) throw refused();
      const value = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, bytesRead));
      bytes.fill(0);
      return value;
    } finally { await file.close(); }
  } catch { throw refused(); }
}
