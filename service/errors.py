"""稳定错误码。HTTP 层据此返回状态码，审计日志据此记录拒绝原因。"""


class ServiceError(Exception):
    http = 400

    def __init__(self, code, message, http=None, **detail):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail
        if http is not None:
            self.http = http

    def to_dict(self):
        return {"error": self.code, "message": self.message, "detail": self.detail}


class NotFound(ServiceError):
    http = 404


class Conflict(ServiceError):
    http = 409


class Denied(ServiceError):
    http = 403
