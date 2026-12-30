# attack-coverage-mapper

Turns your detection rules (**Sigma YAML** / **Falco YAML**) into a **MITRE
ATT&CK Navigator layer** (JSON) with a coverage heatmap — how many rules cover
each technique — plus an optional standalone HTML heatmap for people who don't
want to open the Navigator.

Standard-library + PyYAML only.

![coverage heatmap](demo/heatmap.png)

*(The PNG above is the generated standalone HTML report, rendered. In the real
Navigator the same data shades the full ATT&CK matrix — see "View in Navigator".)*

## What it does

- Parses ATT&CK technique tags (`attack.t1558.003`, `T1059`, Falco `tags`/`mitre`
  fields) from every rule file in a directory.
- Counts coverage (rules per technique) and attributes which rules cover each.
- Emits a **Navigator layer, format version 4.5** (`navigator` 5.0.0), with a
  score-based gradient heatmap.
- Optionally writes a self-contained HTML heatmap.

## Install

```bash
pip install pyyaml          # only runtime dep
# for tests: pip install pytest
```

## Usage

```bash
# point it at a folder of rules -> layer.json
python -m attack_mapper.cli path/to/rules -o layer.json

# also emit a standalone HTML heatmap, and name the layer
python -m attack_mapper.cli path/to/rules -o layer.json \
    --html coverage.html --name "SOC Detection Coverage"

# declare a specific ATT&CK version / domain
python -m attack_mapper.cli path/to/rules --attack-version 17 --domain enterprise-attack
```

Example run against a Sigma rule set:

```
parsed 12 rule(s) with technique tags
techniques covered: 9
total mappings: 13
top techniques:
  T1003.001    2 rule(s)
  T1136.001    2 rule(s)
  ...
wrote layer.json
```

Flags: `rules_dir` (positional), `-o/--output`, `--html`, `--name`,
`--attack-version`, `--domain`, `--quiet`.

## View in the ATT&CK Navigator

1. Open the Navigator: <https://mitre-attack.github.io/attack-navigator/>
2. **Open Existing Layer → Upload from local** and choose your `layer.json`.
   (Or host the JSON and use **Load from URL**.)
3. The matrix shades each covered technique by rule count, using the gradient in
   the layer. Hover a technique to see the rule list (in its `comment`).

The layer declares `enterprise-attack` and ATT&CK version 17 by default — change
`--attack-version` to match the Navigator version you load it into (layers can
only be combined within the same domain + ATT&CK version).

## Layer format

The output conforms to **ATT&CK Navigator layer format v4.5** (current spec):

```json
{
  "name": "...",
  "versions": {"attack": "17", "navigator": "5.0.0", "layer": "4.5"},
  "domain": "enterprise-attack",
  "techniques": [
    {"techniqueID": "T1003.001", "score": 2, "enabled": true,
     "comment": "2 rule(s): ...", "showSubtechniques": true}
  ],
  "gradient": {"colors": ["#ffe8b3","#ffb84d","#ff7a33","#d7191c"],
               "minValue": 0, "maxValue": 2}
}
```

`score` = number of rules covering the technique; the `gradient.maxValue` is set
from the data so the heatmap auto-scales.

## Tests

```bash
pytest
```

14 tests covering tag parsing (Sigma `tags`, Falco rule lists + `mitre` field,
normalisation, malformed YAML, recursive scan), coverage counting, and layer
generation (current versions, required technique fields, gradient scaling, empty
input, and a guard that **no field outside the v4.5 spec is emitted**).

## Testing status

Run end-to-end against real rule sets (a 12-rule Sigma collection and a Falco
rule file): parsing, counting, `layer.json`, and the HTML heatmap all produced
correctly. The layer was validated two ways: structurally (all required fields
present) and against the **official v4.5 field list** from the
`mitre-attack/attack-navigator` spec — confirming **zero invented fields**.
Format/version values (`layer` 4.5, `navigator` 5.0.0) were taken from the
current spec and official MITRE layer files, not from memory. The only step not
done here is loading the file into a live Navigator instance (a browser web app);
do that with the steps above.

## License

MIT.
