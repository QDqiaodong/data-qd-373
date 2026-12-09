from scenario import install, query, refresh, station

with station() as (proc, config, stream):
    assert query(stream, {'watch': 'bench'})['revision'] == 1
    before = query(stream, {'sample': 47})
    install(config, 2, {'bench': False})
    rejected = refresh(proc, stream, lambda r: r['reload'] != 'ready')
    assert rejected['revision'] == 1
    print(f'Invalid file kept revision {rejected["revision"]}: {rejected["reload"]}')
    install(config, 2, {'bench': 45})
    refresh(proc, stream, lambda r: r['revision'] == 2)
    after = query(stream, {'sample': 47})
    assert (before['sequence'], before['alert'], after['sequence'], after['alert']) == (1, False, 2, True)
    print(f'Same TCP session to PID {proc.pid}: {before} -> {after}')
