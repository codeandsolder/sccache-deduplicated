# The Rust wrappers, native sys crate, and JWT facade must all refer to
# the same Git source identity. Legacy storage providers must be absent.
# Cargo.lock and cargo metadata pin branch selectors by their resolved hash.
# Direct and transitive consumers must still agree on the entire source ID.
def locked_source($source_pattern):
    type == "string" and test($source_pattern) and
    (split("#") as $parts | ($parts[0] | split("?")[1]) as $selector |
        ($selector == "branch=main" or $selector == ("rev=" + $parts[1])));
def family($names; $source_pattern):
    .packages as $packages
    | [$names[] as $name | [$packages[] | select(.name == $name)]] as $members
    | if all($members[]; length == 1) then
          [$members[][] | .source] | unique
          | if length == 1 and (.[0] | locked_source($source_pattern))
            then .[0]
            else error("inconsistent source identities for " + ($names | join(", ")) + ": " + tostring)
            end
      else error("missing or duplicate package in " + ($names | join(", ")) + ": " + ($members | map(map({name,version,source})) | tostring))
      end;
{
    btls: family(["btls","btls-sys","tokio-btls","jsonwebtoken-btls"]; "^git\\+https://github\\.com/codeandsolder/btls-fast\\.git\\?(branch=main|rev=[a-f0-9]{40})#[a-f0-9]{40}$"),
    wreq: family(["wreq"]; "^git\\+https://github\\.com/codeandsolder/wreq-exp\\.git\\?(branch=main|rev=[a-f0-9]{40})#[a-f0-9]{40}$"),
    legacy_storage_absent: (
        if any(.packages[]; .name | test("^(opendal($|-)|reqsign($|-))")) then
            error("retired storage dependency remains in native release")
        else true end
    )
}
