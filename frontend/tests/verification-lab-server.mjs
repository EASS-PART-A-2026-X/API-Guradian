import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
const backend = fileURLToPath(new URL("../../backend/", import.meta.url));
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
    "app.verification_lab:app",
    "--host",
    "127.0.0.1",
    "--port",
    "8013",
  ],
  { cwd: backend, stdio: "inherit" },
);
child.on("error", (error) => {
  console.error(error);
  process.exit(1);
});
child.on("exit", (code) => process.exit(code || 0));
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => child.kill());
