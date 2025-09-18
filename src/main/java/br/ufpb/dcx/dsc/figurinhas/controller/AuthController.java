package br.ufpb.dcx.dsc.figurinhas.controller;


import br.ufpb.dcx.dsc.figurinhas.config.JwtUtil;
import br.ufpb.dcx.dsc.figurinhas.models.User;
import br.ufpb.dcx.dsc.figurinhas.repository.UserRepository;
import br.ufpb.dcx.dsc.figurinhas.services.UserService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;
    private final UserService userService;

    public AuthController(UserRepository userRepository,
                          PasswordEncoder passwordEncoder,
                          JwtUtil jwtUtil,
                          UserService userService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
        this.userService = userService;
    }

    @PostMapping("/login")
    public String login(@RequestBody Map<String, String> body) {
        User user = userRepository.findByUsername(body.get("username"))
                .orElseThrow(() -> new RuntimeException("User not found"));

        if (passwordEncoder.matches(body.get("password"), user.getPassword())) {
            return jwtUtil.generateToken(user.getNome());
        } else {
            throw new RuntimeException("Invalid password");
        }
    }

    @PostMapping("/change-password")
    public String changePassword(@RequestBody Map<String, String> body) {
        userService.changePassword(body.get("username"), body.get("newPassword"));
        return "Password updated successfully";
    }

    @GetMapping("/private")
    public String privateRoute() {
        return "This is a private route. You are authenticated!";
    }
}

