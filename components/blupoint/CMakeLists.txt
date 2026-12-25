# Portable exploit core. No ESP-IDF dependency on purpose: the same sources
# compile on the host (host_test/) for byte-for-byte parity against the Python.
idf_component_register(
    SRCS
        "bp_offsets_gen.c"
        "bp_bytes.c"
        "bp_fw.c"
        "bp_rop.c"
        "bp_packets.c"
        "bp_kaslr.c"
        "bp_relapse_stages.c"
        "bp_relapse.c"
    INCLUDE_DIRS "."
)
