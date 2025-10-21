package com.jithin.spring_auth_app.controllers;

import com.jithin.spring_auth_app.dto.LoginRequestBody;
import com.jithin.spring_auth_app.dto.PasswordResetRequestBody;
import com.jithin.spring_auth_app.entites.User;
import com.jithin.spring_auth_app.services.UsersService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/users")
@CrossOrigin(origins="http://localhost:5173")//this is temporary till we add the spring security
public class UsersController {

    final UsersService usersService;

    public UsersController(UsersService usersService) {
        this.usersService = usersService;
    }

    @PostMapping("/register")
    public Object registerUser(@RequestBody User body){
       return usersService.registerUser(body);

    }
    @PostMapping("/login")
    public Object loginUser(@RequestBody LoginRequestBody body){
        return usersService.loginUser(body);

    }

    @GetMapping("/get-logged-in-user")
    public Object getLoggedInUser(){
        return usersService.getLoggedInUser();
    }

    @PostMapping("/verify-email")
    public Object verifyEmail(@RequestParam("token") String token){
        return usersService.verifyEmail(token);
    }
    @PostMapping("/send-password-reset-mail")
    public Object sendPasswordResetMail(@RequestParam("email") String email){
        return usersService.sendPasswordResetEmail(email);
    }

    @PostMapping("/reset-password")
    public Object resetPassword(@RequestBody PasswordResetRequestBody body){
        return usersService.passwordReset(body);
    }


}
