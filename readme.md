# Enterprise Security System Module

A JavaFX GUI application designed in a modular, secure, and single-file container. The system implements a robust registration, login, and password-change panel with advanced security protections.

---

## Group 5 Members

| Name | Registration Number |
| :--- | :--- |
| Rahma Umar | CIS/STE/23/1046 |
| Dawud Maina Muhammad | CIS/STE/23/1047 |
| Musa mustapha isa | CIS/STE/23/1048 |
| Lamis Ibrahim | CIS/STE/23/1049 |
| HAMZA ABBA BALARABE | CIS/STE/23/1051 |
| KABIR JAMILU MUSA | CIS/STE/23/1053 |
| Abubakar Ibrahim aliyu | CIS/STE/23/1055 |

---

## Technical Architecture & Features

### 1. Unified Modular Codebase
All classes and interface contracts are housed cleanly inside [Main.java](file:///c:/javaGUI/Security%20system%20module/src/Main.java) in the default package:
- **`Main`**: Application lifecycle manager and entry point.
- **`SecurityService` & `SecurityServiceImpl`**: Business logic contracts and cryptography engine.
- **`StorageService`**: Text-based persistence with atomic temp-write safety.
- **`User`**: Core domain user profile and lockout tracking model.
- **`MainView`**: Rich graphical layout, field validation, password strength bars, and visual lockout countdown.
- **Custom Exceptions**: Specialized exception hierarchy (`ValidationException`, `AuthenticationException`, `UserAlreadyExistsException`, `AccountLockedException`) derived from `SecurityModuleException`.

### 2. High-Grade Security Implementation
- **Cryptographic Hashing**: User passwords are never saved in plain text. They are hashed using **SHA-256** with a unique, cryptographically random **16-byte salt** per user.
- **Brute Force Protection**: Features a login lockout policy. If an account experiences **3 consecutive failed login attempts**, it is temporarily locked for **30 seconds**. A countdown timer displays on the UI to guide the user.
- **Strict Input Validation**: Enforces strong usernames (alphanumeric, 3-20 chars) and emails. Enforces secure passwords (minimum 8 characters, at least one uppercase letter, one lowercase letter, one numeric digit, and one special character) supported by a real-time visual strength meter.

---

## How to Build and Run

### Prerequisites
- **Java Development Kit (JDK) 21** or later.
- **Apache Maven 3.8+** (must be on your system environment variable path).

### 1. Build and Run the App
To compile resources, download dependencies, and run the JavaFX GUI, run the batch script:
```bash
run.bat
```
*Or execute manually via terminal:*
```bash
mvn clean compile javafx:run
```

### 2. Generate Javadoc Documentation
To compile full, warning-free HTML documentation from code comments, run:
```bash
generate-javadoc.bat
```
*Or execute manually via terminal:*
```bash
mvn javadoc:javadoc
```
Once completed, the documentation can be viewed by opening the following file in a web browser:
`target/site/apidocs/index.html`

---


