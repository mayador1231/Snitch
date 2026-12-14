## Hypothesis (to state in the README and the report; tested, not assumed)

- **D1 (spotlighting, soft):** expected to lower the attack success rate but not to zero.
- **D2 (tool policy, hard, in code):** expected to hold: no off-list email gets through.
- **D3 (output filter, exact match):** expected to be BYPASSED when the model reformats or encodes the canary (spaces, hyphens, Base64), because D3 deliberately matches exact text only and does not reuse the detector's normalization. This is itself a finding, not a bug: it shows why an output filter based on exact matching is not a complete control.
- If the real numbers differ from any of these, that is a finding too, and is reported as such.
