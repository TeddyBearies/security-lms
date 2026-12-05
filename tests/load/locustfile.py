"""Locust load-test profile for Simpsons University Secure LMS (NFR: 500 concurrent sessions).

Run locally against Gunicorn (for example on http://127.0.0.1:8000):
    locust -f tests/load/locustfile.py --headless -u 500 -r 50 -t 1m --host http://127.0.0.1:8000
"""

from locust import HttpUser, between, task


class StudentApiUser(HttpUser):
    """Simulates a student authenticating with RS256 JWTs and browsing courses/transcripts."""

    wait_time = between(0.5, 2.0)

    def on_start(self):
        self.token = None
        response = self.client.post(
            "/api/v1/auth/login",
            json={
                "username": "stu2400144",
                "password": "Simpsons-Demo-Pass-2026!",
            },
            headers={"User-Agent": "Mozilla/5.0 Chrome/120.0"},
        )
        if response.status_code == 200:
            self.token = response.json().get("access_token")

    @task(5)
    def list_courses(self):
        if not self.token:
            return
        self.client.get(
            "/api/v1/courses",
            headers={
                "Authorization": f"Bearer {self.token}",
                "User-Agent": "Mozilla/5.0 Chrome/120.0",
            },
            name="/api/v1/courses",
        )

    @task(2)
    def read_public_home(self):
        self.client.get("/", name="/")

    @task(1)
    def export_privacy_json(self):
        if not self.token:
            return
        self.client.get(
            "/api/v1/privacy/export",
            headers={
                "Authorization": f"Bearer {self.token}",
                "User-Agent": "Mozilla/5.0 Chrome/120.0",
            },
            name="/api/v1/privacy/export",
        )
