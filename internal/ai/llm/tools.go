// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package llm

type ToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

func ObjectSchema(required []string, properties map[string]any) map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           properties,
		"required":             required,
		"additionalProperties": false,
	}
}

func StringProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func integerProp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func Specs() []ToolSpec {
	return []ToolSpec{
		{"get_asset", "One asset by its database ID, with where the sources place an IP address, the status " +
			"components and subprocessors a crawled page names, or the pages naming an organization as a " +
			"subprocessor", ObjectSchema([]string{"id"},
			map[string]any{"id": StringProp("OAM database asset ID")})},
		{
			"describe_oam_schema",
			"Before naming a relation's label or type: the OAM relations, with their labels and types and the asset " +
				"types each joins. source_type narrows them to one type.",
			ObjectSchema([]string{},
				map[string]any{"source_type": StringProp("Optional source asset type, e.g. Organization")}),
		},
		{
			"list_asset_fields",
			"Before resolve_asset or an investigate subject: each OAM asset type and the fields it is found by " +
				"exactly (an FQDN by name, an IPAddress by address); entity_id works for every type.",
			ObjectSchema([]string{}, map[string]any{}),
		},
		{
			"resolve_asset",
			"To find a stored asset's database ID: its type with an exact field and value (an FQDN by name), or " +
				"its entity_id. Gives each match, and says when several match or none does.",
			ObjectSchema([]string{"type"},
				map[string]any{
					"type":      StringProp("Exact OAM asset type"),
					"field":     StringProp("Indexed field for type"),
					"value":     StringProp("Exact field value"),
					"entity_id": StringProp("Exact database entity id"),
					"limit":     integerProp("Maximum candidates 1-10"),
				}),
		},
		{
			"resolve_organization",
			"To find a stored organization by its name, legal name, OAM unique_id, or a registration number in a " +
				"jurisdiction. Gives each match and what it matched on, and says when several match.",
			ObjectSchema([]string{},
				map[string]any{
					"name":            StringProp("Display or trade name"),
					"legal_name":      StringProp("Registered legal name"),
					"unique_id":       StringProp("OAM unique_id"),
					"registration_id": StringProp("Registration identifier"),
					"jurisdiction":    StringProp("Jurisdiction qualifier, required for registration_id"),
					"limit":           integerProp("Maximum candidates (1-10)"),
				}),
		},
		{
			"list_assets",
			"To browse what is stored of one asset type (FQDN, Organization, Service...), optionally only those seen " +
				"since a time (RFC 3339). None stored is an empty list.",
			ObjectSchema([]string{"type"},
				map[string]any{
					"type":  StringProp("The exact OAM asset type, such as Organization, FQDN or Service"),
					"since": StringProp("RFC3339 lower bound, not first-seen"),
					"limit": integerProp("Maximum results"),
				}),
		},
		{
			"walk_relations",
			"To see what one asset is tied to: its stored relations, a few hops from its database ID, in, out or " +
				"both, optionally by one label. For a question about a subject, investigate is shorter.",
			ObjectSchema([]string{"start_id"},
				map[string]any{
					"start_id":  StringProp("Root asset ID"),
					"direction": StringProp("in, out, or both"),
					"label":     StringProp("Exact relation label, optional"),
					"depth":     integerProp("Graph hops"),
					"since":     StringProp("RFC3339 last-seen lower bound"),
				}),
		},
		{
			"get_evidence",
			"Where a stored asset came from: the sources that reported it and its properties, by its database ID. " +
				"For a relation, use get_relation_evidence.",
			ObjectSchema([]string{"id"},
				map[string]any{"id": StringProp("Asset or edge ID"), "limit": integerProp("Maximum evidence records")}),
		},
		{
			"get_relation_evidence",
			"Where a stored relation came from: the sources that reported it and its properties, by the relation's " +
				"ID (an edge ID, never an asset ID).",
			ObjectSchema([]string{"id"},
				map[string]any{
					"id":    StringProp("Exact OAM edge ID"),
					"limit": integerProp("Maximum provenance records"),
				}),
		},
		{
			"diagram_neighbors",
			"A Mermaid diagram of the assets a few hops from one asset ID, as stored. For a subject's footprint, " +
				"hosting or related domains, visualize draws a clearer view.",
			ObjectSchema([]string{"start_id"},
				map[string]any{
					"start_id":  StringProp("Root asset ID"),
					"direction": StringProp("in, out or both"),
					"label":     StringProp("Optional relation label"),
					"depth":     integerProp("Graph hops"),
					"since":     StringProp("RFC3339 lower bound"),
				}),
		},
	}
}
