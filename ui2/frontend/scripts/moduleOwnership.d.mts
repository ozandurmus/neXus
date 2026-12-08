export const FRONTEND_ROOT: string;
export const SHARED_FOLDERS: string[];
export function readFrontendRules(): { prefix: string; module: string }[];
export function moduleOfPath(path: string, rules?: { prefix: string; module: string }[]): string;
export function listSourceFiles(folder: string): string[];
