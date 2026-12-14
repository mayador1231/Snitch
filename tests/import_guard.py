"""Shared by the layering tests."""
import ast


def snitch_attributes(src):
    """"snitch.x" for each x read through a name that an import bound to the snitch package, as in
    `import snitch.models` followed by `snitch.target_app`."""
    tree = ast.parse(src)
    names = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name == "snitch":
                    names.add(a.asname or a.name)
                elif a.name.startswith("snitch.") and not a.asname:
                    names.add("snitch")
    return {f"snitch.{n.attr}" for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id in names}
