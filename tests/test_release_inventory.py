"""Release checks must cover the routes registered by the running app."""
import inspect

def test_release_route_permissions(tmp_path,monkeypatch):
    monkeypatch.setenv('HNSOC_CONFIG',str(tmp_path/'empty.yaml'))
    (tmp_path/'empty.yaml').write_text('{}')
    from soc.web import app
    from scripts.security.route_inventory import routes
    actual={}
    registered = [route for group in app.routes for route in
                  (group.original_router.routes if hasattr(group, "original_router") else [group])]
    for route in registered:
        if not hasattr(route,'dependant'):
            continue
        deps = route.dependant.dependencies
        for method in route.methods:
            actual[method,route.path] = inspect.getclosurevars(deps[0].call).nonlocals['perm'] if deps else None
    checks = routes()
    assert len(checks) == len(actual)
    assert {(x['method'],x['path']):x['perm'] for x in checks} == actual
    assert actual['POST','/integrations/events/import']=='admin'
    assert actual['GET','/learn/academy']=='read'
    assert actual['POST','/sigma/activate']=='admin'
