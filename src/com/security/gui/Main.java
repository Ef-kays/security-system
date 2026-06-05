package com.security.gui;

import javafx.animation.*;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Stage;
import javafx.util.Duration;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Main application entry point for the JavaFX Security System Module.
 * Initializes core services, configures the primary window stage, 
 * loads the application styles, and displays the main graphical user interface.
 */
public class Main extends Application {
    /**
     * Default constructor for Main.
     */
    public Main() {
        super();
    }

    private SecurityService securityService;

    @Override
    public void init() {
        try {
            StorageService storageService = new StorageService();
            this.securityService = new SecurityServiceImpl(storageService);
        } catch (SecurityModuleException e) {
            System.err.println("CRITICAL ERROR: Failed to initialize security services.");
            e.printStackTrace();
            PlatformExit();
        }
    }

    @Override
    public void start(Stage stage) {
        if (securityService == null) {
            System.err.println("Security service was not initialized properly. Shutting down.");
            stage.close();
            return;
        }

        MainView mainView = new MainView(securityService);
        Scene scene = new Scene(mainView, 800, 600);
        
        try {
            var cssResource = getClass().getResource("/style.css");
            if (cssResource != null) {
                scene.getStylesheets().add(cssResource.toExternalForm());
            } else {
                System.err.println("Warning: style.css not found in classpath.");
            }
        } catch (Exception e) {
            System.err.println("Error loading stylesheet: " + e.getMessage());
        }

        stage.setTitle("Enterprise Security System Module");
        stage.setMinWidth(500);
        stage.setMinHeight(500);
        stage.setScene(scene);
        stage.show();
    }

    private void PlatformExit() {
        Platform.runLater(() -> {
            Platform.exit();
            System.exit(1);
        });
    }

    /**
     * Entry point to launch the JavaFX application.
     *
     * @param args command-line arguments passed to the application
     */
    public static void main(String[] args) {
        launch(args);
    }
}

// =========================================================================
// CUSTOM EXCEPTIONS
// =========================================================================

/**
 * Base exception class for all security-related errors in the Security System Module.
 */
class SecurityModuleException extends Exception {
    /**
     * Constructs a new SecurityModuleException with the specified detail message.
     *
     * @param message the detail message describing the error
     */
    public SecurityModuleException(String message) {
        super(message);
    }
}

/**
 * Exception thrown when user input validation fails (e.g. invalid email format, weak password).
 */
class ValidationException extends SecurityModuleException {
    /**
     * Constructs a new ValidationException with the specified detail message.
     *
     * @param message the detail message describing the validation failure
     */
    public ValidationException(String message) {
        super(message);
    }
}

/**
 * Exception thrown when user authentication fails (e.g. incorrect credentials).
 */
class AuthenticationException extends SecurityModuleException {
    /**
     * Constructs a new AuthenticationException with the specified detail message.
     *
     * @param message the detail message describing the authentication failure
     */
    public AuthenticationException(String message) {
        super(message);
    }
}

/**
 * Exception thrown when trying to register a user with a username that is already taken.
 */
class UserAlreadyExistsException extends SecurityModuleException {
    /**
     * Constructs a new UserAlreadyExistsException with the specified detail message.
     *
     * @param message the detail message describing the conflict
     */
    public UserAlreadyExistsException(String message) {
        super(message);
    }
}

/**
 * Exception thrown when an authentication attempt is made on a temporarily locked account.
 */
class AccountLockedException extends SecurityModuleException {
    private final long secondsRemaining;

    /**
     * Constructs a new AccountLockedException with the specified detail message
     * and lockout time remaining.
     *
     * @param message          the detail message describing the lockout
     * @param secondsRemaining seconds remaining until the account is unlocked
     */
    public AccountLockedException(String message, long secondsRemaining) {
        super(message);
        this.secondsRemaining = secondsRemaining;
    }

    /**
     * Gets the remaining lockout time in seconds.
     *
     * @return seconds remaining until account unlocking is allowed
     */
    public long getSecondsRemaining() {
        return secondsRemaining;
    }
}

// =========================================================================
// DATA MODEL
// =========================================================================

/**
 * Represents a registered user in the security system.
 * Holds user profile information, security credentials (hash/salt), 
 * and login failure tracking metrics.
 */
class User {
    private final String username;
    private final String email;
    private String passwordHash;
    private String salt;
    private int failedLoginAttempts;
    private long lockoutTime;

    /**
     * Constructs a new User profile with security parameters.
     *
     * @param username     the user's unique username (precondition: must not be null or blank)
     * @param email        the user's email address (precondition: must not be null or blank)
     * @param passwordHash the cryptographically secure hash of the user's password
     * @param salt         the unique cryptographic salt generated for this user
     */
    public User(String username, String email, String passwordHash, String salt) {
        assert username != null && !username.trim().isEmpty() : "Username cannot be null or empty";
        assert email != null && !email.trim().isEmpty() : "Email cannot be null or empty";
        assert passwordHash != null && !passwordHash.trim().isEmpty() : "Password hash cannot be null or empty";
        assert salt != null && !salt.trim().isEmpty() : "Salt cannot be null or empty";

        this.username = username;
        this.email = email;
        this.passwordHash = passwordHash;
        this.salt = salt;
        this.failedLoginAttempts = 0;
        this.lockoutTime = 0;
    }

    /**
     * Gets the user's unique username.
     *
     * @return the username
     */
    public String getUsername() {
        return username;
    }

    /**
     * Gets the user's email address.
     *
     * @return the email address
     */
    public String getEmail() {
        return email;
    }

    /**
     * Gets the password hash.
     *
     * @return the password hash
     */
    public String getPasswordHash() {
        return passwordHash;
    }

    /**
     * Sets a new password hash. Typically used during password change.
     *
     * @param passwordHash the new password hash (precondition: must not be null or blank)
     */
    public void setPasswordHash(String passwordHash) {
        assert passwordHash != null && !passwordHash.trim().isEmpty() : "New hash cannot be null or empty";
        this.passwordHash = passwordHash;
    }

    /**
     * Gets the unique cryptographic salt.
     *
     * @return the salt
     */
    public String getSalt() {
        return salt;
    }

    /**
     * Sets a new cryptographic salt. Typically used during password change.
     *
     * @param salt the new salt (precondition: must not be null or blank)
     */
    public void setSalt(String salt) {
        assert salt != null && !salt.trim().isEmpty() : "New salt cannot be null or empty";
        this.salt = salt;
    }

    /**
     * Gets the number of consecutive failed login attempts.
     *
     * @return failed attempts count
     */
    public int getFailedLoginAttempts() {
        return failedLoginAttempts;
    }

    /**
     * Increments the failed login attempts by one.
     */
    public void incrementFailedAttempts() {
        this.failedLoginAttempts++;
    }

    /**
     * Resets the failed login attempts and clears the lockout status.
     */
    public void resetFailedAttempts() {
        this.failedLoginAttempts = 0;
        this.lockoutTime = 0;
    }

    /**
     * Gets the absolute timestamp (in milliseconds since epoch) when the account lockout ends.
     *
     * @return lockout expiration timestamp, or 0 if not locked
     */
    public long getLockoutTime() {
        return lockoutTime;
    }

    /**
     * Locks the user account until a specified duration from the current time.
     *
     * @param durationMs the lockout duration in milliseconds (precondition: must be positive)
     */
    public void lock(long durationMs) {
        assert durationMs > 0 : "Lockout duration must be positive";
        this.lockoutTime = System.currentTimeMillis() + durationMs;
    }

    /**
     * Checks if the user is currently locked out.
     *
     * @return true if the current system time is less than the lockout expiration timestamp
     */
    public boolean isLockedOut() {
        if (lockoutTime <= 0) {
            return false;
        }
        return System.currentTimeMillis() < lockoutTime;
    }

    /**
     * Gets the remaining lockout time in seconds.
     *
     * @return seconds remaining until account unlocking, or 0 if not locked out
     */
    public long getRemainingLockoutSeconds() {
        if (!isLockedOut()) {
            return 0;
        }
        long remainingMs = lockoutTime - System.currentTimeMillis();
        return Math.max(0, remainingMs / 1000);
    }
}

// =========================================================================
// SERVICES
// =========================================================================

/**
 * Service defining core security operations: user registration, 
 * authentication (login), and password modification.
 */
interface SecurityService {

    /**
     * Registers a new user in the system.
     *
     * @param username        the requested unique username (precondition: must not be null or blank, alphanumeric only)
     * @param email           the user's email address (precondition: must not be null or blank, must follow basic format)
     * @param password        the chosen password (precondition: must not be null or blank, min 8 chars, mixed case, number, special char)
     * @param confirmPassword the password confirmation string (precondition: must match password)
     * @return the newly registered User object (postcondition: user is persisted to storage)
     * @throws ValidationException        if any input is blank, the email is malformed, 
     *                                    the password is weak, or confirmPassword does not match
     * @throws UserAlreadyExistsException if the username is already registered (case-insensitive)
     * @throws SecurityModuleException    if storage persistence fails
     */
    User register(String username, String email, String password, String confirmPassword) 
            throws SecurityModuleException;

    /**
     * Authenticates a user in the system.
     * Increments failure attempts and locks accounts for 30 seconds after 3 consecutive failures.
     *
     * @param username the user's username (precondition: must not be null or blank)
     * @param password the user's password (precondition: must not be null or blank)
     * @return the authenticated User object (postcondition: failed login counter is reset)
     * @throws ValidationException     if the username or password is blank
     * @throws AuthenticationException if the credentials do not match or the user is not found
     * @throws AccountLockedException   if the account is locked due to brute force protection
     * @throws SecurityModuleException  if storage persistence fails
     */
    User login(String username, String password) throws SecurityModuleException;

    /**
     * Changes an existing user's password.
     *
     * @param username           the user's username (precondition: must not be null or blank)
     * @param oldPassword        the user's current password (precondition: must not be null or blank)
     * @param newPassword        the new password (precondition: must not be null or blank, min 8 chars, mixed case, number, special char)
     * @param confirmNewPassword the new password confirmation string (precondition: must match newPassword)
     * @throws ValidationException     if any input is blank, the new password is weak, or confirmation fails
     * @throws AuthenticationException if the old password is incorrect or the user is not found
     * @throws AccountLockedException   if the account is locked and cannot perform changes
     * @throws SecurityModuleException  if storage persistence fails
     */
    void changePassword(String username, String oldPassword, String newPassword, String confirmNewPassword) 
            throws SecurityModuleException;
}

/**
 * Handles the persistence of user accounts in the file system.
 * Serializes and deserializes User data into a text-based storage format.
 * Employs atomic file replacement mechanisms to prevent file corruption.
 */
class StorageService {
    private final Path filePath;

    /**
     * Constructs a StorageService with a default database file location.
     * The database file is created in the current working directory.
     */
    public StorageService() {
        this(Paths.get("security_users.dat"));
    }

    /**
     * Constructs a StorageService with a custom database file location.
     *
     * @param filePath the file path where database records are stored (precondition: must not be null)
     */
    public StorageService(Path filePath) {
        assert filePath != null : "File path cannot be null";
        this.filePath = filePath;
    }

    /**
     * Loads all user profiles from the database file.
     * If the file does not exist, an empty map is returned.
     *
     * @return a map of lowercased usernames to User objects
     * @throws IOException if an error occurs while reading the file
     */
    public Map<String, User> loadUsers() throws IOException {
        Map<String, User> users = new HashMap<>();
        if (!Files.exists(filePath)) {
            return users;
        }

        try (BufferedReader reader = Files.newBufferedReader(filePath)) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) {
                    continue;
                }
                String[] parts = line.split(":", -1);
                if (parts.length < 6) {
                    continue;
                }
                
                String username = parts[0];
                String email = parts[1];
                String hash = parts[2];
                String salt = parts[3];
                int failedAttempts;
                long lockout;

                try {
                    failedAttempts = Integer.parseInt(parts[4]);
                    lockout = Long.parseLong(parts[5]);
                } catch (NumberFormatException e) {
                    failedAttempts = 0;
                    lockout = 0;
                }

                User user = new User(username, email, hash, salt);
                if (failedAttempts > 0) {
                    for (int i = 0; i < failedAttempts; i++) {
                        user.incrementFailedAttempts();
                    }
                }
                if (lockout > 0) {
                    user.lock(lockout - System.currentTimeMillis());
                }
                users.put(username.toLowerCase(), user);
            }
        }
        return users;
    }

    /**
     * Saves all user profiles to the database file.
     * Writes to a temporary file first, then replaces the actual file atomically.
     *
     * @param users the map of usernames to User objects (precondition: must not be null)
     * @throws IOException if an error occurs while writing the file
     */
    public void saveUsers(Map<String, User> users) throws IOException {
        assert users != null : "Users map cannot be null";

        Path parentDir = filePath.getParent();
        if (parentDir != null && !Files.exists(parentDir)) {
            Files.createDirectories(parentDir);
        }

        Path tempPath = filePath.resolveSibling(filePath.getFileName() + ".tmp");
        try (BufferedWriter writer = Files.newBufferedWriter(tempPath)) {
            writer.write("# Security System Module Users Database\n");
            writer.write("# Format: username:email:passwordHash:salt:failedLoginAttempts:lockoutTime\n");
            for (User user : users.values()) {
                String line = String.format("%s:%s:%s:%s:%d:%d\n",
                        user.getUsername(),
                        user.getEmail(),
                        user.getPasswordHash(),
                        user.getSalt(),
                        user.getFailedLoginAttempts(),
                        user.getLockoutTime()
                );
                writer.write(line);
            }
        }
        Files.move(tempPath, filePath, StandardCopyOption.REPLACE_EXISTING);
    }
}

/**
 * Implementation of the {@link SecurityService} interface.
 * Implements security checks, SHA-256 password hashing, validation rules, 
 * account locking, and persistence via {@link StorageService}.
 */
class SecurityServiceImpl implements SecurityService {
    private static final int MAX_FAILED_ATTEMPTS = 3;
    private static final long LOCKOUT_DURATION_MS = 30 * 1000; // 30 seconds

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[a-zA-Z0-9_+&*-]+(?:\\.[a-zA-Z0-9_+&*-]+)*@(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,7}$"
    );

    private static final Pattern USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9]{3,20}$");

    private final StorageService storageService;
    private final Map<String, User> userCache;

    /**
     * Constructs a SecurityServiceImpl and loads users from the database.
     *
     * @param storageService the storage service for loading/saving data (precondition: must not be null)
     * @throws SecurityModuleException if an error occurs loading the database
     */
    public SecurityServiceImpl(StorageService storageService) throws SecurityModuleException {
        assert storageService != null : "StorageService cannot be null";
        this.storageService = storageService;
        try {
            this.userCache = storageService.loadUsers();
        } catch (IOException e) {
            throw new SecurityModuleException("Failed to load user database: " + e.getMessage());
        }
    }

    @Override
    public synchronized User register(String username, String email, String password, String confirmPassword) 
            throws SecurityModuleException {
        assert username != null : "Username parameter is null";
        assert email != null : "Email parameter is null";
        assert password != null : "Password parameter is null";
        assert confirmPassword != null : "ConfirmPassword parameter is null";

        validateUsername(username);
        validateEmail(email);
        validatePasswordComplexity(password);

        if (!password.equals(confirmPassword)) {
            throw new ValidationException("Passwords do not match.");
        }

        String lowerUsername = username.toLowerCase();
        if (userCache.containsKey(lowerUsername)) {
            throw new UserAlreadyExistsException("Username '" + username + "' is already registered.");
        }

        String salt = generateSalt();
        String hash = hashPassword(password, salt);

        User newUser = new User(username, email, hash, salt);
        userCache.put(lowerUsername, newUser);

        persistChanges();
        return newUser;
    }

    @Override
    public synchronized User login(String username, String password) throws SecurityModuleException {
        assert username != null : "Username parameter is null";
        assert password != null : "Password parameter is null";

        if (username.trim().isEmpty()) {
            throw new ValidationException("Username cannot be empty.");
        }
        if (password.trim().isEmpty()) {
            throw new ValidationException("Password cannot be empty.");
        }

        String lowerUsername = username.toLowerCase();
        User user = userCache.get(lowerUsername);

        if (user == null) {
            throw new AuthenticationException("Invalid username or password.");
        }

        if (user.isLockedOut()) {
            throw new AccountLockedException("Account is temporarily locked. Try again in " 
                    + user.getRemainingLockoutSeconds() + " seconds.", user.getRemainingLockoutSeconds());
        }

        String inputHash = hashPassword(password, user.getSalt());
        if (inputHash.equals(user.getPasswordHash())) {
            user.resetFailedAttempts();
            persistChanges();
            return user;
        } else {
            user.incrementFailedAttempts();
            if (user.getFailedLoginAttempts() >= MAX_FAILED_ATTEMPTS) {
                user.lock(LOCKOUT_DURATION_MS);
                persistChanges();
                throw new AccountLockedException("Account is temporarily locked due to 3 failed login attempts. Try again in " 
                        + (LOCKOUT_DURATION_MS / 1000) + " seconds.", LOCKOUT_DURATION_MS / 1000);
            }
            persistChanges();
            throw new AuthenticationException("Invalid username or password.");
        }
    }

    @Override
    public synchronized void changePassword(String username, String oldPassword, String newPassword, String confirmNewPassword) 
            throws SecurityModuleException {
        assert username != null : "Username parameter is null";
        assert oldPassword != null : "Old password parameter is null";
        assert newPassword != null : "New password parameter is null";
        assert confirmNewPassword != null : "Confirm new password parameter is null";

        if (username.trim().isEmpty()) {
            throw new ValidationException("Username cannot be empty.");
        }
        if (oldPassword.trim().isEmpty()) {
            throw new ValidationException("Current password cannot be empty.");
        }

        String lowerUsername = username.toLowerCase();
        User user = userCache.get(lowerUsername);
        if (user == null) {
            throw new AuthenticationException("User not found.");
        }

        if (user.isLockedOut()) {
            throw new AccountLockedException("Account is temporarily locked. Try again in " 
                    + user.getRemainingLockoutSeconds() + " seconds.", user.getRemainingLockoutSeconds());
        }

        String oldHash = hashPassword(oldPassword, user.getSalt());
        if (!oldHash.equals(user.getPasswordHash())) {
            user.incrementFailedAttempts();
            if (user.getFailedLoginAttempts() >= MAX_FAILED_ATTEMPTS) {
                user.lock(LOCKOUT_DURATION_MS);
                persistChanges();
                throw new AccountLockedException("Account is temporarily locked due to 3 failed login attempts. Try again in " 
                        + (LOCKOUT_DURATION_MS / 1000) + " seconds.", LOCKOUT_DURATION_MS / 1000);
            }
            persistChanges();
            throw new AuthenticationException("Incorrect current password.");
        }

        validatePasswordComplexity(newPassword);
        if (!newPassword.equals(confirmNewPassword)) {
            throw new ValidationException("New passwords do not match.");
        }

        if (newPassword.equals(oldPassword)) {
            throw new ValidationException("New password cannot be the same as the current password.");
        }

        String newSalt = generateSalt();
        String newHash = hashPassword(newPassword, newSalt);

        user.setSalt(newSalt);
        user.setPasswordHash(newHash);
        user.resetFailedAttempts();
        
        persistChanges();
    }

    private void validateUsername(String username) throws ValidationException {
        if (username == null || username.trim().isEmpty()) {
            throw new ValidationException("Username cannot be empty.");
        }
        if (!USERNAME_PATTERN.matcher(username).matches()) {
            throw new ValidationException("Username must be between 3 and 20 alphanumeric characters.");
        }
    }

    private void validateEmail(String email) throws ValidationException {
        if (email == null || email.trim().isEmpty()) {
            throw new ValidationException("Email cannot be empty.");
        }
        if (!EMAIL_PATTERN.matcher(email).matches()) {
            throw new ValidationException("Email format is invalid.");
        }
    }

    private void validatePasswordComplexity(String password) throws ValidationException {
        if (password == null || password.isEmpty()) {
            throw new ValidationException("Password cannot be empty.");
        }
        if (password.length() < 8) {
            throw new ValidationException("Password must be at least 8 characters long.");
        }
        boolean hasUppercase = false;
        boolean hasLowercase = false;
        boolean hasDigit = false;
        boolean hasSpecial = false;

        String specialChars = "!@#$%^&*()-_=+[]{}|;:',.<>/?~`\"\\";

        for (char c : password.toCharArray()) {
            if (Character.isUpperCase(c)) hasUppercase = true;
            else if (Character.isLowerCase(c)) hasLowercase = true;
            else if (Character.isDigit(c)) hasDigit = true;
            else if (specialChars.indexOf(c) >= 0) hasSpecial = true;
        }

        if (!hasUppercase) {
            throw new ValidationException("Password must contain at least one uppercase letter.");
        }
        if (!hasLowercase) {
            throw new ValidationException("Password must contain at least one lowercase letter.");
        }
        if (!hasDigit) {
            throw new ValidationException("Password must contain at least one numeric digit.");
        }
        if (!hasSpecial) {
            throw new ValidationException("Password must contain at least one special character.");
        }
    }

    private String generateSalt() {
        SecureRandom random = new SecureRandom();
        byte[] saltBytes = new byte[16];
        random.nextBytes(saltBytes);
        return bytesToHex(saltBytes);
    }

    private String hashPassword(String password, String salt) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(hexToBytes(salt));
            byte[] hashBytes = digest.digest(password.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 encryption is not supported on this runtime environment", e);
        }
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    private byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] data = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            data[i / 2] = (byte) ((Character.digit(hex.charAt(i), 16) << 4)
                                 + Character.digit(hex.charAt(i+1), 16));
        }
        return data;
    }

    private void persistChanges() throws SecurityModuleException {
        try {
            storageService.saveUsers(userCache);
        } catch (IOException e) {
            throw new SecurityModuleException("Failed to persist security database changes: " + e.getMessage());
        }
    }
}

// =========================================================================
// VIEW / GRAPHICAL USER INTERFACE
// =========================================================================

/**
 * The main Graphical User Interface view container.
 * Manages forms and coordinates transition animations, input validations,
 * password strength, and lockout timers.
 */
class MainView extends StackPane {
    private final SecurityService securityService;
    private final StackPane cardContainer;

    private VBox activeForm;
    private Timeline lockoutTimeline;

    /**
     * Constructs the MainView. Sets up the background and centers the card container.
     *
     * @param securityService the security logic service provider (precondition: must not be null)
     */
    public MainView(SecurityService securityService) {
        assert securityService != null : "SecurityService cannot be null in MainView constructor";
        this.securityService = securityService;

        getStyleClass().add("main-bg");

        cardContainer = new StackPane();
        cardContainer.getStyleClass().add("glass-card");
        
        StackPane.setAlignment(cardContainer, Pos.CENTER);
        getChildren().add(cardContainer);

        showLoginForm();
    }

    /**
     * Displays the Login Form with a fade transition.
     */
    public void showLoginForm() {
        VBox loginForm = createLoginForm();
        transitionTo(loginForm);
    }

    /**
     * Displays the Registration Form with a fade transition.
     */
    public void showRegistrationForm() {
        VBox registerForm = createRegistrationForm();
        transitionTo(registerForm);
    }

    /**
     * Displays the Change Password Form with a fade transition.
     */
    public void showChangePasswordForm() {
        VBox changePasswordForm = createChangePasswordForm();
        transitionTo(changePasswordForm);
    }

    /**
     * Animates the transition between the currently active form and a new form.
     * Implements slide and fade transition.
     *
     * @param newForm the form to transition to (precondition: must not be null)
     */
    private void transitionTo(VBox newForm) {
        assert newForm != null : "Cannot transition to a null form";

        if (lockoutTimeline != null) {
            lockoutTimeline.stop();
        }

        if (activeForm == null) {
            activeForm = newForm;
            cardContainer.getChildren().add(newForm);
            return;
        }

        VBox oldForm = activeForm;
        activeForm = newForm;

        newForm.setOpacity(0.0);
        newForm.setTranslateY(20);
        cardContainer.getChildren().add(newForm);

        FadeTransition fadeOut = new FadeTransition(Duration.millis(250), oldForm);
        fadeOut.setFromValue(1.0);
        fadeOut.setToValue(0.0);

        TranslateTransition translateOut = new TranslateTransition(Duration.millis(250), oldForm);
        translateOut.setByY(-20);

        FadeTransition fadeIn = new FadeTransition(Duration.millis(250), newForm);
        fadeIn.setFromValue(0.0);
        fadeIn.setToValue(1.0);

        TranslateTransition translateIn = new TranslateTransition(Duration.millis(250), newForm);
        translateIn.setFromY(20);
        translateIn.setToY(0);

        ParallelTransition transition = new ParallelTransition(fadeOut, translateOut, fadeIn, translateIn);
        transition.setOnFinished(e -> {
            cardContainer.getChildren().remove(oldForm);
            oldForm.setTranslateY(0);
        });
        transition.play();
    }

    private VBox createLoginForm() {
        VBox form = new VBox(16);
        form.setAlignment(Pos.TOP_LEFT);

        Label title = new Label("Secure Portal");
        title.getStyleClass().add("form-title");
        Label subtitle = new Label("Please log in to your account");
        subtitle.getStyleClass().add("form-subtitle");
        VBox header = new VBox(4, title, subtitle);
        header.setPadding(new Insets(0, 0, 10, 0));

        Label usernameLabel = new Label("Username");
        usernameLabel.getStyleClass().add("input-label");
        TextField usernameField = new TextField();
        usernameField.setPromptText("Enter your username");

        Label passwordLabel = new Label("Password");
        passwordLabel.getStyleClass().add("input-label");
        PasswordField passwordField = new PasswordField();
        passwordField.setPromptText("Enter your password");

        Button loginButton = new Button("Sign In");
        loginButton.getStyleClass().add("primary-button");
        loginButton.setMaxWidth(Double.MAX_VALUE);

        Label feedbackLabel = new Label();
        feedbackLabel.setVisible(false);
        feedbackLabel.setManaged(false);

        HBox footer = new HBox(10);
        footer.setAlignment(Pos.CENTER);
        footer.setPadding(new Insets(10, 0, 0, 0));
        
        Button registerLink = new Button("Create account");
        registerLink.getStyleClass().add("link-button");
        registerLink.setOnAction(e -> showRegistrationForm());

        Button changePassLink = new Button("Change password");
        changePassLink.getStyleClass().add("link-button");
        changePassLink.setOnAction(e -> showChangePasswordForm());

        footer.getChildren().addAll(registerLink, new Label("|"), changePassLink);
        footer.getChildren().forEach(n -> {
            if (n instanceof Label) ((Label) n).setStyle("-fx-text-fill: rgba(255,255,255,0.3);");
        });

        loginButton.setOnAction(e -> {
            String username = usernameField.getText();
            String password = passwordField.getText();

            loginButton.setDisable(true);
            hideFeedback(feedbackLabel);

            try {
                User user = securityService.login(username, password);
                showFeedback(feedbackLabel, "Welcome back, " + user.getUsername() + "! Login successful.", "success-message");
                usernameField.clear();
                passwordField.clear();
            } catch (AccountLockedException ex) {
                startLockoutCountdown(feedbackLabel, ex.getSecondsRemaining(), loginButton, usernameField, passwordField);
            } catch (SecurityModuleException ex) {
                showFeedback(feedbackLabel, ex.getMessage(), "error-message");
                loginButton.setDisable(false);
            }
        });

        form.getChildren().addAll(header, usernameLabel, usernameField, passwordLabel, passwordField, feedbackLabel, loginButton, footer);
        return form;
    }

    private VBox createRegistrationForm() {
        VBox form = new VBox(12);
        form.setAlignment(Pos.TOP_LEFT);

        Label title = new Label("Register Profile");
        title.getStyleClass().add("form-title");
        Label subtitle = new Label("Create a new secure credentials profile");
        subtitle.getStyleClass().add("form-subtitle");
        VBox header = new VBox(4, title, subtitle);
        header.setPadding(new Insets(0, 0, 5, 0));

        Label usernameLabel = new Label("Username");
        usernameLabel.getStyleClass().add("input-label");
        TextField usernameField = new TextField();
        usernameField.setPromptText("Alphanumeric, 3-20 chars");

        Label emailLabel = new Label("Email Address");
        emailLabel.getStyleClass().add("input-label");
        TextField emailField = new TextField();
        emailField.setPromptText("username@domain.com");

        Label passwordLabel = new Label("Password");
        passwordLabel.getStyleClass().add("input-label");
        PasswordField passwordField = new PasswordField();
        passwordField.setPromptText("Min 8 chars, mixed case, number & symbol");

        ProgressBar strengthBar = new ProgressBar(0);
        strengthBar.getStyleClass().add("strength-meter");
        strengthBar.setMaxWidth(Double.MAX_VALUE);
        strengthBar.setVisible(false);
        strengthBar.setManaged(false);

        passwordField.textProperty().addListener((observable, oldValue, newValue) -> {
            if (newValue.isEmpty()) {
                strengthBar.setVisible(false);
                strengthBar.setManaged(false);
            } else {
                strengthBar.setVisible(true);
                strengthBar.setManaged(true);
                int score = calculatePasswordStrength(newValue);
                updateStrengthMeter(strengthBar, score);
            }
        });

        Label confirmLabel = new Label("Confirm Password");
        confirmLabel.getStyleClass().add("input-label");
        PasswordField confirmField = new PasswordField();
        confirmField.setPromptText("Confirm your password");

        Button registerButton = new Button("Register");
        registerButton.getStyleClass().add("primary-button");
        registerButton.setMaxWidth(Double.MAX_VALUE);

        Label feedbackLabel = new Label();
        feedbackLabel.setVisible(false);
        feedbackLabel.setManaged(false);

        HBox footer = new HBox(10);
        footer.setAlignment(Pos.CENTER);
        footer.setPadding(new Insets(10, 0, 0, 0));
        
        Button loginLink = new Button("Back to sign in");
        loginLink.getStyleClass().add("link-button");
        loginLink.setOnAction(e -> showLoginForm());
        footer.getChildren().addAll(loginLink);

        registerButton.setOnAction(e -> {
            String username = usernameField.getText();
            String email = emailField.getText();
            String password = passwordField.getText();
            String confirm = confirmField.getText();

            hideFeedback(feedbackLabel);

            try {
                securityService.register(username, email, password, confirm);
                showFeedback(feedbackLabel, "Profile registered successfully! Returning to Login...", "success-message");
                
                Timeline delay = new Timeline(new KeyFrame(Duration.seconds(2), event -> showLoginForm()));
                delay.play();
            } catch (SecurityModuleException ex) {
                showFeedback(feedbackLabel, ex.getMessage(), "error-message");
            }
        });

        form.getChildren().addAll(
                header, 
                usernameLabel, usernameField, 
                emailLabel, emailField, 
                passwordLabel, passwordField, strengthBar,
                confirmLabel, confirmField, 
                feedbackLabel, 
                registerButton, 
                footer
        );
        return form;
    }

    private VBox createChangePasswordForm() {
        VBox form = new VBox(12);
        form.setAlignment(Pos.TOP_LEFT);

        Label title = new Label("Change Password");
        title.getStyleClass().add("form-title");
        Label subtitle = new Label("Update credentials for an existing account");
        subtitle.getStyleClass().add("form-subtitle");
        VBox header = new VBox(4, title, subtitle);
        header.setPadding(new Insets(0, 0, 5, 0));

        Label usernameLabel = new Label("Username");
        usernameLabel.getStyleClass().add("input-label");
        TextField usernameField = new TextField();
        usernameField.setPromptText("Enter your username");

        Label oldPasswordLabel = new Label("Current Password");
        oldPasswordLabel.getStyleClass().add("input-label");
        PasswordField oldPasswordField = new PasswordField();
        oldPasswordField.setPromptText("Enter current password");

        Label newPasswordLabel = new Label("New Password");
        newPasswordLabel.getStyleClass().add("input-label");
        PasswordField newPasswordField = new PasswordField();
        newPasswordField.setPromptText("Min 8 chars, mixed case, number & symbol");

        ProgressBar strengthBar = new ProgressBar(0);
        strengthBar.getStyleClass().add("strength-meter");
        strengthBar.setMaxWidth(Double.MAX_VALUE);
        strengthBar.setVisible(false);
        strengthBar.setManaged(false);

        newPasswordField.textProperty().addListener((observable, oldValue, newValue) -> {
            if (newValue.isEmpty()) {
                strengthBar.setVisible(false);
                strengthBar.setManaged(false);
            } else {
                strengthBar.setVisible(true);
                strengthBar.setManaged(true);
                int score = calculatePasswordStrength(newValue);
                updateStrengthMeter(strengthBar, score);
            }
        });

        Label confirmLabel = new Label("Confirm New Password");
        confirmLabel.getStyleClass().add("input-label");
        PasswordField confirmField = new PasswordField();
        confirmField.setPromptText("Confirm new password");

        Button changeButton = new Button("Update Password");
        changeButton.getStyleClass().add("primary-button");
        changeButton.setMaxWidth(Double.MAX_VALUE);

        Label feedbackLabel = new Label();
        feedbackLabel.setVisible(false);
        feedbackLabel.setManaged(false);

        HBox footer = new HBox(10);
        footer.setAlignment(Pos.CENTER);
        footer.setPadding(new Insets(10, 0, 0, 0));
        
        Button loginLink = new Button("Back to sign in");
        loginLink.getStyleClass().add("link-button");
        loginLink.setOnAction(e -> showLoginForm());
        footer.getChildren().addAll(loginLink);

        changeButton.setOnAction(e -> {
            String username = usernameField.getText();
            String oldPassword = oldPasswordField.getText();
            String newPassword = newPasswordField.getText();
            String confirm = confirmField.getText();

            hideFeedback(feedbackLabel);
            changeButton.setDisable(true);

            try {
                securityService.changePassword(username, oldPassword, newPassword, confirm);
                showFeedback(feedbackLabel, "Password changed successfully! Returning to Login...", "success-message");
                
                Timeline delay = new Timeline(new KeyFrame(Duration.seconds(2), event -> showLoginForm()));
                delay.play();
            } catch (AccountLockedException ex) {
                startLockoutCountdown(feedbackLabel, ex.getSecondsRemaining(), changeButton, usernameField, oldPasswordField);
            } catch (SecurityModuleException ex) {
                showFeedback(feedbackLabel, ex.getMessage(), "error-message");
                changeButton.setDisable(false);
            }
        });

        form.getChildren().addAll(
                header, 
                usernameLabel, usernameField, 
                oldPasswordLabel, oldPasswordField, 
                newPasswordLabel, newPasswordField, strengthBar,
                confirmLabel, confirmField, 
                feedbackLabel, 
                changeButton, 
                footer
        );
        return form;
    }

    private void showFeedback(Label label, String message, String styleClass) {
        label.getStyleClass().removeAll("error-message", "success-message", "warning-message");
        label.getStyleClass().add(styleClass);
        label.setText(message);
        label.setManaged(true);
        label.setVisible(true);
    }

    private void hideFeedback(Label label) {
        label.setText("");
        label.setVisible(false);
        label.setManaged(false);
    }

    private int calculatePasswordStrength(String password) {
        if (password.length() < 8) {
            return 1;
        }
        int checksPassed = 0;
        if (password.matches(".*[A-Z].*")) checksPassed++;
        if (password.matches(".*[a-z].*")) checksPassed++;
        if (password.matches(".*[0-9].*")) checksPassed++;
        if (password.matches(".*[!@#$%^&*()\\-_=+[\\]{}|;:',.<>/?~`\"\\\\].*")) checksPassed++;

        if (checksPassed <= 2) {
            return 1;
        } else if (checksPassed == 3) {
            return 2;
        } else {
            return 3;
        }
    }

    private void updateStrengthMeter(ProgressBar bar, int score) {
        bar.getStyleClass().removeAll("strength-bar-weak", "strength-bar-medium", "strength-bar-strong");
        switch (score) {
            case 1:
                bar.setProgress(0.33);
                bar.getStyleClass().add("strength-bar-weak");
                break;
            case 2:
                bar.setProgress(0.66);
                bar.getStyleClass().add("strength-bar-medium");
                break;
            case 3:
                bar.setProgress(1.0);
                bar.getStyleClass().add("strength-bar-strong");
                break;
            default:
                bar.setProgress(0.0);
                break;
        }
    }

    private void startLockoutCountdown(Label feedbackLabel, long totalSeconds, Button actionButton, Control... inputs) {
        actionButton.setDisable(true);
        for (Control c : inputs) {
            c.setDisable(true);
        }

        final long[] secondsLeft = {totalSeconds};

        if (lockoutTimeline != null) {
            lockoutTimeline.stop();
        }

        lockoutTimeline = new Timeline();
        lockoutTimeline.setCycleCount(Animation.INDEFINITE);

        KeyFrame keyFrame = new KeyFrame(Duration.seconds(1), event -> {
            if (secondsLeft[0] <= 0) {
                lockoutTimeline.stop();
                hideFeedback(feedbackLabel);
                actionButton.setDisable(false);
                for (Control c : inputs) {
                    c.setDisable(false);
                }
            } else {
                showFeedback(feedbackLabel, "Account is temporarily locked. Try again in " + secondsLeft[0] + " seconds.", "error-message");
                secondsLeft[0]--;
            }
        });

        lockoutTimeline.getKeyFrames().add(keyFrame);
        lockoutTimeline.play();
    }
}
