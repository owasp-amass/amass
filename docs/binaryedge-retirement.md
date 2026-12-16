# BinaryEdge retirement

Coalition discontinued the standalone BinaryEdge service on March 31, 2025.
The BinaryEdge website now redirects to Coalition's
[transition FAQ](https://help.coalitioninc.com/?article=binaryedge-transition-faq-34383910057371).

Amass no longer loads BinaryEdge or sends requests to its API. The example
datasources file no longer advertises it.

Existing `datasources.yaml` entries for BinaryEdge still load without errors.
They are unused and can be deleted. Existing `FQDN->BinaryEdge` transformation
rules and BinaryEdge entries in transformation exclusion lists also still load;
they have no BinaryEdge handler to run. Remove them when updating configuration.
A configuration targeting only BinaryEdge will no longer produce discoveries
through that source; select an available source explicitly. Amass does not
substitute another provider for a BinaryEdge transformation.

There is no BinaryEdge-specific command-line flag in this version. The generic
`-include` and `-exclude` flags remain unchanged. At present, the enumeration CLI
parses those flags without applying the source filters, so they should not be
relied on to restrict providers. This is pre-existing behavior.

For Go callers, `api.NewBinaryEdge()` remains as a deprecated compatibility stub.
Its name remains `BinaryEdge`, `Start` emits a warning and returns success without
registering handlers, and `Stop` does nothing. Remove the constructor from custom
plugin lists. No credentials are sent and no replacement source is selected.
