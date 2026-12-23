#include <idc.idc>

// This fixed script runs inside IDA. No debugger, external commands or sample execution.
static overview(file, count)
{
    auto f, ea, i, line;
    f = fopen(get_idb_path() + file, "wb");
    if (!f) qexit(11);
    ea = get_inf_attr(INF_START_EA);
    fprintf(f, "image_base=%a entry_va=%a\n", get_imagebase(), ea);
    if (count >= 0)
        fprintf(f, "function_count=%d\n", count);
    for (i = 0; i < 32 && ea != BADADDR; i++)
    {
        line = generate_disasm_line(ea, GENDSM_FORCE_CODE);
        if (line == "") break;
        fprintf(f, "%a %s\n", ea, substr(line, 0, 150));
        ea = next_head(ea, BADADDR);
        if (ea >= get_inf_attr(INF_START_EA) + 256) break;
    }
    fprintf(f, "END\n");
    fclose(f);
}

static main()
{
    auto ea, count;
    overview(".entry", -1);
    auto_wait();
    count = 0;
    for (ea = get_next_func(0); ea != BADADDR; ea = get_next_func(ea))
        count++;
    overview(".summary", count);
    qexit(0);
}
