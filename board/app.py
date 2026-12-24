import os

from flask import Flask, render_template

import auth
import db
import posts

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),  # 운영에선 환경변수로 고정 (재시작 시 로그인 유지)
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",  # 외부 사이트에서 오는 POST(CSRF) 차단
    SESSION_COOKIE_SECURE=os.environ.get("INSECURE_COOKIE") != "1",  # HTTPS에서만 쿠키 전송 (로컬 HTTP 테스트만 끔)
)
app.teardown_appcontext(db.close_db)
app.register_blueprint(auth.bp)
app.register_blueprint(posts.bp)


@app.errorhandler(400)
def bad_request(_error):
    # 400은 앱의 안내 화면(만료된 링크 등)에도 쓰여 nginx error_page로 바꾸지 않고 여기서 처리한다.
    return render_template(
        "auth_message.html", title="요청을 처리할 수 없습니다",
        message="페이지를 새로고침한 뒤 다시 시도해 주세요.", action=None,
    ), 400


db.init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
