/**
 * @file packages/runtime-guardian/src/scan-gate/route-template.ts
 * @description Matches request paths against the route templates of an application
 * ("/exports/:id.sql"). Segments are compared as text, with one wildcard per segment and no regular
 * expression, so a template sent by a customer cannot cause slow matching.
 */

import { DEFAULT_TRAP_SUFFIXES, normalizePath } from './signals.js';

interface TemplateSegment {
  head: string;
  tail: string;
  wildcard: boolean;
}

/** "report-:id.sql" becomes head "report-", a wildcard and tail ".sql". */
function parseSegment(segment: string): TemplateSegment {
  const first = segment.indexOf(':');
  if (first === -1) return { head: segment, tail: '', wildcard: false };
  const tail = segment.slice(segment.lastIndexOf(':') + 1).replace(/^\w+(?:-\w+)*/, '');
  return { head: segment.slice(0, first), tail, wildcard: true };
}

function parseTemplate(template: string): TemplateSegment[] {
  return template.toLowerCase().split('/').map(parseSegment);
}

/** Compiles templates once. Example: routeTemplateMatcher(['/exports/:id.sql'])('/exports/42.sql') === true */
export function routeTemplateMatcher(templates: readonly string[]): (path: string) => boolean {
  const parsed = templates.map(parseTemplate);
  return (path) => {
    if (parsed.length === 0) return false;
    const segments = normalizePath(path).split('/');
    return parsed.some((template) => template.length === segments.length && template.every(({ head, tail, wildcard }, i) => {
      const segment = segments[i] ?? '';
      if (!wildcard) return segment === head;
      return segment.length > head.length + tail.length && segment.startsWith(head) && segment.endsWith(tail);
    }));
  };
}

/** A concrete request path for a template. Example: exampleRequestPath('/exports/:id.sql') === '/exports/1.sql' */
export function exampleRequestPath(template: string): string {
  return template.split('/').map(parseSegment).map(({ head, tail, wildcard }) => (wildcard ? `${head}1${tail}` : head)).join('/');
}

/**
 * The declared routes whose requests can end in a decoy suffix: the template itself ends in one
 * ("/export.sql", "/exports/:id.sql") or its last segment is a free parameter ("/files/:name").
 * A template with no literal text ("/:slug") is left out, or it would switch the suffix decoys off
 * for every path of that depth.
 */
export function suffixServedRoutes(
  routes: ReadonlyArray<{ path: string }>,
  suffixes: readonly string[] = DEFAULT_TRAP_SUFFIXES
): string[] {
  return routes.map((route) => route.path).filter((path) => {
    const segments = parseTemplate(path);
    const last = segments[segments.length - 1];
    if (!last) return false;
    const ending = last.wildcard ? last.tail : last.head;
    if (suffixes.some((suffix) => ending.endsWith(suffix))) return true;
    return last.wildcard && last.tail === '' && segments.some(({ head, tail }) => head !== '' || tail !== '');
  });
}
