import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const backend = fileURLToPath(new URL("../../backend/", import.meta.url));
const temporary = mkdtempSync(path.join(tmpdir(), "api-guardian-ex2-"));
const python =
  process.env.BACKEND_PYTHON ||
  path.join(
    backend,
    ".venv",
    process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
  );
const child = spawn(
  python,
  [
    "-m",
    "uvicorn",
    "browser_app:app",
    "--app-dir",
    "tests",
    "--host",
    "127.0.0.1",
    "--port",
    "8010",
  ],
  {
    cwd: backend,
    env: {
      ...process.env,
      DATABASE_URL: `sqlite:///${path.join(temporary, "test.db").replaceAll("\\", "/")}`,
      SCAN_ALLOWED_ORIGINS: "http://127.0.0.1:8012",
    },
    stdio: "inherit",
  },
);
child.on("error", (error) => {
  console.error(
    "Create the backend virtual environment with uv sync --locked first.",
    error.message,
  );
  rmSync(temporary, { recursive: true, force: true });
  process.exit(1);
});
child.on("exit", (code) => {
  rmSync(temporary, { recursive: true, force: true });
  process.exit(code || 0);
});
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => child.kill());
