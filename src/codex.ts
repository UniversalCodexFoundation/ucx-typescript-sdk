// SPDX-License-Identifier: MIT OR Apache-2.0
//
// codex.ts —— metadata/codex.json 与 content/struct.json 的 JSON 映射（UCX-FORMAT §4）。
//
// 宽松反序列化：未知字段忽略，缺失可选字段为 undefined，不报错（SDK-API §1.2）。
// JSON 文件中字段用 snake_case，本 SDK 对外字段用 camelCase（§2 命名映射）。

import {
  Codex,
  Structure,
  StructureNode,
  Title,
  Creator,
  Identifier,
} from "./types.js";
import { ParseError } from "./errors.js";

/** 把任意值解释为对象（否则抛 ParseError）。 */
function asObject(v: unknown, context: string): Record<string, unknown> {
  if (v === null || typeof v !== "object" || Array.isArray(v)) {
    throw new ParseError(`${context}: expected JSON object`);
  }
  return v as Record<string, unknown>;
}

/** 安全取字符串字段。 */
function str(o: Record<string, unknown>, key: string): string | undefined {
  const v = o[key];
  return typeof v === "string" ? v : undefined;
}

/** 安全取数字字段。 */
function num(o: Record<string, unknown>, key: string): number | undefined {
  const v = o[key];
  return typeof v === "number" ? v : undefined;
}

/** 安全取字符串数组字段。 */
function strArr(o: Record<string, unknown>, key: string): string[] | undefined {
  const v = o[key];
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string");
  return undefined;
}

/** 解析 codex.json 字节为 Codex 结构。 */
export function parseCodex(bytes: Uint8Array): Codex {
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder("utf-8").decode(bytes));
  } catch (e) {
    throw new ParseError(`codex.json: invalid JSON: ${(e as Error).message}`);
  }
  const o = asObject(json, "codex.json");

  // identifier（必填）。
  const identObj = asObject(o["identifier"] ?? {}, "codex.json.identifier");
  const ucxId = str(identObj, "ucx_id");
  if (ucxId === undefined) {
    throw new ParseError("codex.json: missing identifier.ucx_id");
  }
  const identifier: Identifier = {
    ucxId,
    isbn: str(identObj, "isbn"),
    issn: str(identObj, "issn"),
    doi: str(identObj, "doi"),
    custom: identObj["custom"] as Record<string, string> | undefined,
  };

  // title（必填）。
  const titleObj = asObject(o["title"] ?? {}, "codex.json.title");
  const titleMain = str(titleObj, "main");
  if (titleMain === undefined) {
    throw new ParseError("codex.json: missing title.main");
  }
  const title: Title = {
    main: titleMain,
    subtitle: str(titleObj, "subtitle"),
    original: str(titleObj, "original"),
    short: str(titleObj, "short"),
  };

  // creators（必填，≥1）。
  const creatorsRaw = o["creators"];
  if (!Array.isArray(creatorsRaw) || creatorsRaw.length === 0) {
    throw new ParseError("codex.json: creators must be a non-empty array");
  }
  const creators: Creator[] = creatorsRaw.map((c, i) => {
    const co = asObject(c, `codex.json.creators[${i}]`);
    const name = str(co, "name");
    const role = str(co, "role");
    if (name === undefined || role === undefined) {
      throw new ParseError(
        `codex.json: creators[${i}] requires name and role`,
      );
    }
    return { name, role, signatureRef: str(co, "signature_ref") };
  });

  // language（必填）。
  const language = str(o, "language");
  if (language === undefined) {
    throw new ParseError("codex.json: missing language");
  }

  // schemaVersion（= "version"，必填）。
  const schemaVersion = str(o, "version");
  if (schemaVersion === undefined) {
    throw new ParseError("codex.json: missing version");
  }

  // 可选嵌套对象（原样透传子字段）。
  const seriesObj = o["series"] ? asObject(o["series"], "series") : undefined;
  const publisherObj = o["publisher"]
    ? asObject(o["publisher"], "publisher")
    : undefined;
  const descObj = o["description"]
    ? asObject(o["description"], "description")
    : undefined;
  const rightsObj = o["rights"] ? asObject(o["rights"], "rights") : undefined;
  const datesObj = o["dates"] ? asObject(o["dates"], "dates") : undefined;
  const ratingObj = o["rating"] ? asObject(o["rating"], "rating") : undefined;
  const fvObj = o["file_version"]
    ? asObject(o["file_version"], "file_version")
    : undefined;

  return {
    ucxId,
    title,
    creators,
    language,
    series:
      seriesObj && str(seriesObj, "name") !== undefined
        ? {
            name: str(seriesObj, "name")!,
            index: num(seriesObj, "index"),
            total: num(seriesObj, "total"),
          }
        : undefined,
    publisher:
      publisherObj && str(publisherObj, "name") !== undefined
        ? {
            name: str(publisherObj, "name")!,
            imprint: str(publisherObj, "imprint"),
            signatureRef: str(publisherObj, "signature_ref"),
          }
        : undefined,
    genre: strArr(o, "genre"),
    tags: strArr(o, "tags"),
    status: str(o, "status"),
    wordCount: num(o, "word_count"),
    description: descObj
      ? { short: str(descObj, "short"), long: str(descObj, "long") }
      : undefined,
    rights: rightsObj
      ? {
          statement: str(rightsObj, "statement"),
          license: str(rightsObj, "license"),
        }
      : undefined,
    dates: datesObj
      ? {
          created: str(datesObj, "created"),
          published: str(datesObj, "published"),
          modified: str(datesObj, "modified"),
        }
      : undefined,
    cover: str(o, "cover"),
    rating:
      ratingObj &&
      str(ratingObj, "system") !== undefined &&
      str(ratingObj, "value") !== undefined
        ? { system: str(ratingObj, "system")!, value: str(ratingObj, "value")! }
        : undefined,
    fileVersion: fvObj
      ? {
          version: str(fvObj, "version"),
          revision: num(fvObj, "revision"),
          releasedAt: str(fvObj, "released_at"),
          changelog: str(fvObj, "changelog"),
        }
      : undefined,
    identifier,
    schemaVersion,
    raw: o,
  };
}

/** 递归解析一个 StructureNode。 */
function parseNode(v: unknown, ctx: string): StructureNode {
  const o = asObject(v, ctx);
  const title = str(o, "title");
  if (title === undefined) {
    throw new ParseError(`${ctx}: node missing required "title"`);
  }
  const node: StructureNode = {
    title,
    file: str(o, "file"),
    type: str(o, "type"),
    id: str(o, "id"),
    name: str(o, "name"),
    style: str(o, "style"),
  };
  const childrenRaw = o["children"];
  if (Array.isArray(childrenRaw)) {
    node.children = childrenRaw.map((c, i) => parseNode(c, `${ctx}.children[${i}]`));
  }
  if (o["encryption"] && typeof o["encryption"] === "object") {
    node.encryption = o["encryption"] as Record<string, unknown>;
  }
  return node;
}

/** 解析 struct.json 字节为 Structure 结构。 */
export function parseStructure(bytes: Uint8Array): Structure {
  let json: unknown;
  try {
    json = JSON.parse(new TextDecoder("utf-8").decode(bytes));
  } catch (e) {
    throw new ParseError(`struct.json: invalid JSON: ${(e as Error).message}`);
  }
  const o = asObject(json, "struct.json");

  const schemaVersion = str(o, "version");
  if (schemaVersion === undefined) {
    throw new ParseError("struct.json: missing version");
  }
  const structRaw = o["structure"];
  if (!Array.isArray(structRaw)) {
    throw new ParseError("struct.json: missing structure array");
  }
  const nodes = structRaw.map((n, i) => parseNode(n, `struct.json.structure[${i}]`));

  return { schemaVersion, nodes, raw: o };
}

/**
 * 深度优先扁平化所有叶子节点（有 file 的节点）为章节列表，按文档顺序。
 */
export function flattenChapters(structure: Structure): {
  title: string;
  file: string;
  path: string;
}[] {
  const out: { title: string; file: string; path: string }[] = [];
  const walk = (nodes: StructureNode[]): void => {
    for (const n of nodes) {
      if (n.file !== undefined && (!n.children || n.children.length === 0)) {
        out.push({ title: n.title, file: n.file, path: `content/${n.file}` });
      }
      if (n.children) walk(n.children);
    }
  };
  walk(structure.nodes);
  return out;
}
