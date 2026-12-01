/INFO +sccache::native_action\] native_action / {
    ++reports
    key = $(NF-4)
    source = $(NF-3)
    actual_mode = $(NF-2)
    stage = $(NF-1)
    outcome = $NF
}
END {
    if (reports != 1 || length(key) != 64 || key !~ /^[0-9a-f]+$/ ||
        actual_mode != mode || stage != "Compile" || outcome != "success" ||
        (source != "hit" && source != "worker") ||
        (mode == "refresh" && source == "hit")) exit 1
    print key, (exact_source ? source : (source == "hit" ? "hit" : "miss"))
}
