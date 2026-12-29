import { Plugin } from "@opencode/plugin";
import { execFileSync } from "node:child_process";

export default Plugin.define({
  id: "topocheck",
  async setup(ctx) {
    let cachedFault = "";
    try {
      const out = execFileSync("topocheck", ["--json"], {
        cwd: ctx.location.directory,
        encoding: "utf8",
        timeout: 3000,
      });
      const parsed = JSON.parse(out);
      if (parsed && parsed.ok === false) cachedFault = out.trim();
    } catch (err: unknown) {
      const stdout = (err as { stdout?: string })?.stdout?.trim();
      if (stdout?.startsWith("{")) cachedFault = stdout;
    }
    if (!cachedFault) return;
    await ctx.session.hook("context", (event) => {
      event.system.push({
        type: "text",
        text: `topocheck preflight blockers: ${cachedFault}`,
      });
    });
  },
});
