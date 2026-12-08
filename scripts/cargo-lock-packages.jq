# Interpret Cargo's canonical lockfile package records without resolving or
# fetching anything. All consumers use the same name/version/source identity.
def field($name):
      [split("\n")[] | select(startswith($name + " = "))
        | ltrimstr($name + " = ") | fromjson]
      | if length > 1 then error("duplicate lockfile field: " + $name) else .[0] end;
    {packages: (split("\n[[package]]\n")[1:] | map(
      {name: field("name"), version: field("version"), source: field("source")}
      | if (.name | type) != "string" or (.version | type) != "string"
        then error("invalid Cargo.lock package record") else . end))}
