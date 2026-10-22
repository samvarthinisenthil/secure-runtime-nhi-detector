def test_login_page_loads(client):
    resp = client.get("/login")
    assert resp.status_code == 200


def test_dashboard_requires_login(client):
    resp = client.get("/dashboard", follow_redirects=False)
    assert resp.status_code in (302, 401)


def test_login_with_seeded_admin(client):
    resp = client.post("/login", data={"username": "admin", "password": "admin123"}, follow_redirects=True)
    assert resp.status_code == 200
    assert b"NHI Security Overview" in resp.data or b"NHI SENTINEL" in resp.data


def test_register_new_user(client):
    resp = client.post(
        "/register",
        data={"username": "newuser", "email": "new@example.com", "password": "secret123"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
