package io.agentiam.member.config;

import io.agentiam.api.ErrorCode;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.webmvc.error.ErrorController;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** controller에 닿기 전에 filter나 Tomcat이 거절한 요청도 같은 형식으로 답한다. */
@RestController
class ApiErrorController implements ErrorController {

    private final ApiErrors errors;

    ApiErrorController(ApiErrors errors) {
        this.errors = errors;
    }

    @RequestMapping("${spring.web.error.path:/error}")
    ResponseEntity<Object> error(HttpServletRequest request) {
        var status = request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE) instanceof Integer code ? code : 404;
        if (status == 404) {
            return errors.response(ErrorCode.NOT_FOUND, null);
        }
        return errors.response(status < 500 ? ErrorCode.INVALID_REQUEST : ErrorCode.INTERNAL_ERROR, null);
    }
}
