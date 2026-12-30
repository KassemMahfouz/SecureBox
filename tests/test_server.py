import base64, io, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import create_app

b64 = lambda n: base64.b64encode(b"x" * n).decode()

class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.app = create_app(os.path.join(self.tmp.name, "t.db"))
        self.alice, self.bob = self.user("alice"), self.user("bob")

    def tearDown(self):
        self.tmp.cleanup()

    def user(self, name):
        c = self.app.test_client()
        c.post("/api/register", json=dict(username=name, password="password123", public_key=b64(422)))
        c.post("/api/login", json=dict(username=name, password="password123"))
        return c

    def upload(self, client, iv=12):
        return client.post("/api/files", data=dict(name="a.txt", iv=b64(iv), wrapped_key=b64(384),
                                                   data=(io.BytesIO(b"c" * 40), "e.bin")))

    def test_upload_and_download(self):
        fid = self.upload(self.alice).json["id"]
        self.assertEqual(base64.b64decode(self.alice.get(f"/api/files/{fid}").json["data"]), b"c" * 40)

    def test_invalid_inputs(self):
        post = self.app.test_client().post
        ok = dict(username="carol", password="password123", public_key=b64(422))
        for bad in (dict(username="a!"), dict(password="short"), dict(public_key="%%%")):
            self.assertEqual(post("/api/register", json={**ok, **bad}).status_code, 400)
        self.assertEqual(post("/api/register", json={**ok, "username": "alice"}).status_code, 409)
        self.assertEqual(self.upload(self.alice, iv=8).status_code, 400)

    def test_wrong_password_and_no_session(self):
        c = self.app.test_client()
        self.assertEqual(c.post("/api/login", json=dict(username="alice", password="wrongpass")).status_code, 401)
        self.assertEqual(c.get("/api/files").status_code, 401)

    def test_access_control_and_sharing(self):
        fid = self.upload(self.alice).json["id"]
        self.assertEqual(self.bob.get(f"/api/files/{fid}").status_code, 404)
        share = dict(username="bob", wrapped_key=b64(384))
        self.assertEqual(self.bob.post(f"/api/files/{fid}/share", json=share).status_code, 403)
        self.assertEqual(self.alice.post(f"/api/files/{fid}/share", json=share).status_code, 200)
        self.assertEqual(self.bob.get(f"/api/files/{fid}").status_code, 200)

if __name__ == "__main__":
    unittest.main()
