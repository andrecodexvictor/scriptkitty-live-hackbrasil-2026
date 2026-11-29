import chalk from "chalk";

export const C_GREEN  = "\x1b[38;2;0;255;157m";    // Matrix Cyber Green (#00FF9D)
export const C_PINK   = "\x1b[38;2;255;0;255m";    // Hot Magenta (#FF00FF)
export const C_PURPLE = "\x1b[38;2;181;95;230m";   // Cyber Purple (#B55FE6)
export const C_CYAN   = "\x1b[38;2;0;229;255m";    // Neon Cyan (#00E5FF)
export const C_YELLOW = "\x1b[38;2;255;215;0m";    // Gold Yellow (#FFD700)
export const C_RED    = "\x1b[38;2;255;70;70m";    // Ember Red (#FF4646)
export const C_WHITE  = "\x1b[38;2;255;255;255m";  // Pure White (#FFFFFF)
export const BOLD     = "\x1b[1m";
export const RESET    = "\x1b[0m";

export const ANSI_GREEN = C_GREEN;
export const ANSI_PURPLE = C_PURPLE;
export const ANSI_CYAN = C_CYAN;
export const ANSI_YELLOW = C_YELLOW;
export const ANSI_RED = C_RED;
export const ANSI_RESET = RESET;
export const ANSI_BOLD = BOLD;

const mark = chalk.gray;
export const STATIC_BANNER = [
  `  ${mark("▗▖     ▗▖")}   ${chalk.bold("ScriptKitty Live")}`,
  `  ${mark("▐▙▄▄▄▄▄▟▌")}   ${chalk.green("PatchCat")}`,
  `  ${mark("▐")} ${chalk.green("▪   ▪")} ${mark("▌")}   ${chalk.gray("Agent and MCP security")}`,
  `  ${mark(" ▀▚▂▂▂▞▀")}`,
].join("\n");

export function printBanner(): void {
  process.stdout.write(STATIC_BANNER + "\n");
}

export async function animateBanner(): Promise<void> {
  printBanner();
}
