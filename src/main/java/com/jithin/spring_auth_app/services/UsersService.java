package com.jithin.spring_auth_app.services;

import com.jithin.spring_auth_app.dto.LoginRequestBody;
import com.jithin.spring_auth_app.dto.PasswordResetRequestBody;
import com.jithin.spring_auth_app.entites.User;
import com.jithin.spring_auth_app.repositories.UserRepository;
import com.jithin.spring_auth_app.utils.ApiUtils;
import com.jithin.spring_auth_app.utils.JwtUtils;
import com.jithin.spring_auth_app.utils.ResponseBody;
import org.apache.coyote.Response;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.Map;

@Service
public class UsersService {

    final PasswordEncoder passwordEncoder = new BCryptPasswordEncoder();
    final UserRepository userRepository;
    final EmailService emailService;

    @Value("${spring.frontend.url}")
    private String frontendUrl;

    public UsersService(UserRepository userRepository,EmailService emailService) {
        this.emailService = emailService;
        this.userRepository = userRepository;
    }


    public Object registerUser(User body) {

        body.setVerified(false);


        //1.check if the user already exists, if yes return error
        if(userRepository.findByEmail(body.getEmail()).isPresent()){
            ResponseBody responseBody = new ResponseBody(400,false,"Email already exists",null);

            return ApiUtils.apiResponse(responseBody);
        }

        //2.hash the password
        String hashedPassword = passwordEncoder.encode(body.getPassword());
        body.setPassword(hashedPassword);

        //3.save the user to the database
        User savedUser = userRepository.save(body);

        String jwtTokenOfEmail = JwtUtils.createJwtToken(savedUser.getEmail());
        String verificationLink = frontendUrl+"/verify-email?token="+jwtTokenOfEmail;
        String emailContent = "Click the link to verify your email " + verificationLink;
        //4.sending the verification email to the user
        emailService.sendEmail(savedUser.getEmail(),"Verify your email",emailContent);


        ResponseBody responseBody = new ResponseBody(201,true,"User registered successfully",savedUser);
        return ApiUtils.apiResponse(responseBody);


    }

    public Object loginUser(LoginRequestBody body) {

        //step 1: check if the user exists,if not return error

        User existingUser = userRepository.findByEmail(body.getEmail()).orElse(null);
        if(existingUser == null){
            return ApiUtils.apiResponse(new ResponseBody(401,false,"Invalid email",null));
        }


        //step 2: check if the password matches, if not return error
        boolean passwordMathched = passwordEncoder.matches(body.getPassword(), existingUser.getPassword());
        if(!passwordMathched){
            return ApiUtils.apiResponse(new ResponseBody(401,false,"Invalid password",null));
        }

        //step 3: check if the email is verified, if not return error
        if(!existingUser.isVerified()){
            return ApiUtils.apiResponse(new ResponseBody(401,false,"Email not verified",null));
        }

        //step 4: generate a JWT token and return it to the user(implement later)

        String jwtToken = JwtUtils.createJwtToken(existingUser.getEmail());

        //step 5: return the success response.
        existingUser.setPassword("*******");
        return ApiUtils.apiResponse(new ResponseBody(201,true,"User logged in successfully",jwtToken));
    }

    public Object getLoggedInUser(){
        String email = (String) SecurityContextHolder.getContext().getAuthentication().getName();
        User user = userRepository.findByEmail(email).orElse(null);
        if(user == null){
            return ApiUtils.apiResponse(new ResponseBody(403,false,"User not found",null));
    }
        user.setPassword("*******");
        return ApiUtils.apiResponse(new ResponseBody(200,true,"User fetched successfully",user));
    }

    public Object verifyEmail(String token) {
        String email = JwtUtils.validateJwtToken(token);
        if(email == null || email.isEmpty()){
            return ApiUtils.apiResponse(new ResponseBody(400,false,"Invalid token",null));
        }
        User user = userRepository.findByEmail(email).orElse(null);
        if(user == null){
            return ApiUtils.apiResponse(new ResponseBody(400,false,"Invalid token",null));
        }
        user.setVerified(true);
        userRepository.save(user);
        return ApiUtils.apiResponse(new ResponseBody(200,true,"Email verified successfully",null));
    }

    public Object sendPasswordResetEmail(String email){
        User user = userRepository.findByEmail(email).orElse(null);
        if(user == null){
            return ApiUtils.apiResponse(new ResponseBody(400,false,"Email not found",null));
        }
        String jwtTokenOfEmail = JwtUtils.createJwtToken(email);
        String passwordResetLink = frontendUrl+"/reset-password?token="+jwtTokenOfEmail;
        String emailContent = "Click the link to reset your password " + passwordResetLink;
        emailService.sendEmail(email,"Reset Your Password",emailContent);

        return ApiUtils.apiResponse(new ResponseBody(200,true,"Password reset email sent successfully",null));

    }
    public Object passwordReset(PasswordResetRequestBody body){
        String email = JwtUtils.validateJwtToken(body.getToken());
        if(email == null || email.isEmpty()){
            return ApiUtils.apiResponse(new ResponseBody(400,false,"Invalid token",null));
        }
        User user = userRepository.findByEmail(email).orElse(null);
        if(user == null){
            return ApiUtils.apiResponse(new ResponseBody(400,false,"Invalid token",null));
        }
        String hashedPassword = passwordEncoder.encode(body.getPassword());
        user.setPassword(hashedPassword);
        userRepository.save(user);
        return ApiUtils.apiResponse(new ResponseBody(200,true,"Password reset successfully",null));
    }

}
