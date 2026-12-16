import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "../..");
const specPath = resolve(root, "api/openapi.yaml");
const outPath = process.argv[2]
	? resolve(process.cwd(), process.argv[2])
	: resolve(here, "../src/lib/openapi.gen.ts");

const doc = loadYaml(readFileSync(specPath, "utf8"));
const schemas = doc?.components?.schemas ?? {};

function refName(ref) {
	const prefix = "#/components/schemas/";
	return typeof ref === "string" && ref.startsWith(prefix)
		? ref.slice(prefix.length)
		: "unknown";
}

function toTS(schema, indent = "\t") {
	if (!schema || typeof schema !== "object") return "unknown";
	if (schema.$ref) return `components["schemas"][${JSON.stringify(refName(schema.$ref))}]`;
	if (Array.isArray(schema.anyOf)) {
		return schema.anyOf.map((s) => toTS(s, indent)).join(" | ");
	}
	if (Array.isArray(schema.oneOf)) {
		return schema.oneOf.map((s) => toTS(s, indent)).join(" | ");
	}
	if (Array.isArray(schema.allOf)) {
		return schema.allOf.map((s) => toTS(s, indent)).join(" & ");
	}
	if (Array.isArray(schema.enum)) {
		return schema.enum.map((v) => JSON.stringify(v)).join(" | ");
	}
	if (Array.isArray(schema.type)) {
		return schema.type.map((t) => toTS({ ...schema, type: t }, indent)).join(" | ");
	}
	switch (schema.type) {
		case "null":
			return "null";
		case "string":
			return "string";
		case "integer":
		case "number":
			return "number";
		case "boolean":
			return "boolean";
		case "array": {
			const item = toTS(schema.items, indent);
			return `(${item})[]`;
		}
		case "object": {
			const props = schema.properties ?? {};
			const req = new Set(Array.isArray(schema.required) ? schema.required : []);
			const keys = Object.keys(props);
			if (keys.length === 0) {
				if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
					return `Record<string, ${toTS(schema.additionalProperties, indent)}>`;
				}
				return "Record<string, unknown>";
			}
			const nextIndent = `${indent}\t`;
			const lines = keys.map((k) => {
				const opt = req.has(k) ? "" : "?";
				const safeKey = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? k : JSON.stringify(k);
				return `${nextIndent}${safeKey}${opt}: ${toTS(props[k], nextIndent)};`;
			});
			if (schema.additionalProperties && typeof schema.additionalProperties === "object") {
				lines.push(`${nextIndent}[key: string]: ${toTS(schema.additionalProperties, nextIndent)};`);
			}
			return `{\n${lines.join("\n")}\n${indent}}`;
		}
		default:
			return "unknown";
	}
}

const lines = [
	"// Code generated from api/openapi.yaml by scripts/gen-openapi-types.mjs. DO NOT EDIT.",
	"",
	"export interface components {",
	"\tschemas: {",
];

for (const name of Object.keys(schemas)) {
	lines.push(`\t\t${name}: ${toTS(schemas[name], "\t\t")};`);
}

lines.push("\t};", "}", "");

const output = lines.join("\n");
if (process.argv.includes("--check")) {
	const current = readFileSync(outPath, "utf8");
	if (current !== output) {
		console.error("openapi.gen.ts is out of date; run `npm run gen:types`");
		process.exit(1);
	}
} else {
	writeFileSync(outPath, output, "utf8");
}
