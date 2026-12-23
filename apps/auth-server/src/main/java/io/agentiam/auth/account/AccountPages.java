package io.agentiam.auth.account;

import java.security.Principal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.TransactionException;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.ModelAndView;

/** 가입과 로그인 화면. {@code POST /login}은 {@link AccountSecurityConfiguration}의 필터가 처리한다. */
@Controller
class AccountPages {

    static final String LOGIN = "/login";
    static final String SIGNUP = "/signup";

    private static final String SIGNUP_VIEW = "account/signup";
    private static final Logger log = LoggerFactory.getLogger(AccountPages.class);

    private final Accounts accounts;

    AccountPages(Accounts accounts) {
        this.accounts = accounts;
    }

    /** 이미 로그인했어도 양식을 보여 준다. 다른 계정으로 바꿀 수 있다. */
    @GetMapping(LOGIN)
    String login(Principal member, Model model) {
        model.addAttribute("loggedIn", member != null);
        return "account/login";
    }

    @GetMapping(SIGNUP)
    String signup() {
        return SIGNUP_VIEW;
    }

    /**
     * 이미 있는 이메일이어도 새로 가입한 것과 똑같이 답한다. 비밀번호를 담은 객체를 바인딩하지 않는다.
     * 바인딩에 실패하면 Spring이 값을 로그에 남길 수 있다.
     */
    @PostMapping(SIGNUP)
    ModelAndView signup(@RequestParam(defaultValue = "") String email,
            @RequestParam(defaultValue = "") String password,
            @RequestParam(defaultValue = "") String confirmPassword) {
        var normalized = Email.normalize(email);
        if (normalized.isEmpty()) {
            return invalid(email, "이메일 형식이 올바르지 않습니다.");
        }
        if (Passwords.tooShort(password)) {
            return invalid(email, "비밀번호는 " + Passwords.MIN_CHARACTERS + "자 이상이어야 합니다.");
        }
        if (Passwords.tooLong(password)) {
            return invalid(email, "비밀번호가 너무 깁니다. 영문은 72자, 한글은 24자까지 쓸 수 있습니다.");
        }
        if (!password.equals(confirmPassword)) {
            return invalid(email, "두 비밀번호가 다릅니다.");
        }
        accounts.register(normalized.get(), password);
        return new ModelAndView("redirect:" + LOGIN + "?registered");
    }

    @ExceptionHandler({DataAccessException.class, TransactionException.class})
    ModelAndView unavailable(Exception e) {
        log.error("가입을 처리하지 못했다", e);
        return form(HttpStatus.SERVICE_UNAVAILABLE, "", "지금은 가입할 수 없습니다. 잠시 뒤에 다시 시도해 주세요.");
    }

    private static ModelAndView invalid(String email, String message) {
        return form(HttpStatus.BAD_REQUEST, email, message);
    }

    /** 비밀번호는 화면에 되돌려 주지 않는다. */
    private static ModelAndView form(HttpStatus status, String email, String message) {
        var view = new ModelAndView(SIGNUP_VIEW, status);
        view.addObject("email", email);
        view.addObject("message", message);
        return view;
    }
}
