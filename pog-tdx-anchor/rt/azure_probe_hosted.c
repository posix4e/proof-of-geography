#include <lean/lean.h>

lean_obj_res pog_azure_probe_hw(void) {
    return lean_io_result_mk_ok(lean_mk_string("hosted\n"));
}
