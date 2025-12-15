<?php
//Use a namespace
//Purpose: Organizes the code into a namespace to prevent class/function name conflicts.
namespace App\UserSystem;

//Interface: defines contract for user roles
//Defines a contract that all user roles must follow.
//Any class implementing this interface must define getPermissions() returning an array.
interface RoleInterface {
    public function getPermissions(): array;
}

//Trait: reusable method for timestamp logging
//A trait provides reusable code for classes.
//Adds a simple log() function for logging messages.
trait LoggerTrait {
    public function log(string $message) {
        echo "[LOG]: " . $message . "<br />";
    }
}

//Abstract class: base User class, requires displayInfo()
//This is a base class that cannot be instantiated directly.
//It provides shared functionality for all user types.
abstract class AbstractUser {
    //Constant for minimum username length
    //A fixed value used to validate usernames.
    public const MIN_USERNAME_LENGTH = 3;

    //Protected properties: accessible in derived classes
    //username, email: available to the class and child classes.    
    protected string $username;
    protected string $email;

    //Static property to count users
    //userCount: shared across all instances (static).
    protected static int $userCount = 0;

    //Allows the class to use the log() method defined in LoggerTrait.
    use LoggerTrait; // Include trait functionality

    //Constructor sets username and email
    //Initializes properties, validates username.
    //Increments the static user counter.
    //Logs the creation message.
    public function __construct(string $username, string $email) {
        $this->setUsername($username);
        $this->email = $email;
        self::$userCount++;
        $this->log("User '{$this->username}' created. Total users: " . self::$userCount);
    }

    //Destructor
    //Logs user destruction when the object is destroyed.
    //Decrements user counter.
    public function __destruct() {
        $this->log("User '{$this->username}' destroyed.");
        self::$userCount--;

        echo "<br><br><a href='index.html'>Go back to form</a>";
    }

    //Getter static method for user count
    //Returns the total number of users created.
    public static function getUserCount(): int {
        return self::$userCount;
    }

    //Access modifiers: setter with validation
    //Ensures the username meets minimum length.
    //Escapes HTML to prevent XSS attacks.
    public function setUsername(string $username): void {
        if (strlen($username) < self::MIN_USERNAME_LENGTH) {
            throw new \Exception("Username must be at least " . self::MIN_USERNAME_LENGTH . " characters.");
        }
        $this->username = htmlspecialchars($username);
    }

    //Provides controlled access to properties.
    public function getUsername(): string {
        return $this->username;
    }

    //Provides controlled access to properties.
    public function getEmail(): string {
        return $this->email;
    }

    //Abstract method forces derived classes to implement
    //Forces all child classes to implement this method.
    abstract public function displayInfo(): void;

    //Method returning iterable (generator) for user details
    //A generator that returns user details as an iterator.
    public function getDetails(): \Iterator {
        yield 'username' => $this->username;
        yield 'email' => $this->email;
    }
}

//Concrete User class for Admin role, inherits AbstractUser and implements RoleInterface
//Inherits base class and implements the interface.
class AdminUser extends AbstractUser implements RoleInterface {
    
    //Role-specific permissions constant
    //Admin-specific permissions.
    private const PERMISSIONS = ['manage_users', 'edit_content', 'view_reports'];

    // Implement interface method
    //Fulfills the interface contract.
    public function getPermissions(): array {
        return self::PERMISSIONS;
    }

    //Display user info
    //Outputs admin user info to the browser.
    public function displayInfo(): void {
        echo "<h3>Admin User Info:</h3>";
        echo "Username: " . $this->getUsername() . "<br />";
        echo "Email: " . $this->getEmail() . "<br />";
        echo "Permissions: " . implode(', ', $this->getPermissions()) . "<br />";
    }
}

//Concrete User class for Editor role
//Similar structure to Admin, but with fewer permissions.
class EditorUser extends AbstractUser implements RoleInterface {
    
    private const PERMISSIONS = ['edit_content', 'view_reports'];

    public function getPermissions(): array {
        return self::PERMISSIONS;
    }

    public function displayInfo(): void {
        echo "<h3>Editor User Info:</h3>";
        echo "Username: " . $this->getUsername() . "<br />";
        echo "Email: " . $this->getEmail() . "<br />";
        echo "Permissions: " . implode(', ', $this->getPermissions()) . "<br />";
    }
}

//Concrete User class for Guest role
//Has the least permissions.
class GuestUser extends AbstractUser implements RoleInterface {

    private const PERMISSIONS = ['view_content'];

    public function getPermissions(): array {
        return self::PERMISSIONS;
    }

    public function displayInfo(): void {
        echo "<h3>Guest User Info:</h3>";
        echo "Username: " . $this->getUsername() . "<br />";
        echo "Email: " . $this->getEmail() . "<br />";
        echo "Permissions: " . implode(', ', $this->getPermissions()) . "<br />";
    }
}

//Factory to create user by role (demonstrates inheritance + polymorphism)
//Uses the Factory Pattern to create the appropriate user object based on role.
class UserFactory {
    public static function createUser(string $username, string $email, string $role): AbstractUser {
        switch(strtolower($role)) {
            case 'admin':
                return new AdminUser($username, $email);
            case 'editor':
                return new EditorUser($username, $email);
            case 'guest':
                return new GuestUser($username, $email);
            default:
                throw new \Exception("Invalid role: $role");
        }
    }
}

// === PROCESS FORM ===
//Ensures the form was submitted using POST.
try {
    // Basic validation
    if ($_SERVER["REQUEST_METHOD"] !== "POST") {
        throw new \Exception("Invalid request method.");
    }

    //Collects form data with fallback defaults.
    $username = $_POST['username'] ?? '';
    $email = $_POST['email'] ?? '';
    $role = $_POST['role'] ?? '';

    //Checks that all fields are filled.
    if (!$username || !$email || !$role) {
        throw new \Exception("All fields are required.");
    }

    //Validates email format.
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        throw new \Exception("Invalid email format.");
    }

    // Create user instance with factory
    //Creates appropriate user object.
    $user = UserFactory::createUser($username, $email, $role);

    // Display user info
    //Displays user details.
    $user->displayInfo();

    // Display user details using iterable
    //Uses getDetails() to show user data in list form.
    echo "<h4>User Details (iterable):</h4><ul>";
    foreach ($user->getDetails() as $key => $value) {
        echo "<li><strong>$key</strong>: $value</li>";
    }
    echo "</ul>";

    // Show total users (static property/method)
    //Static call to get the total number of users.
    echo "<p><em>Total users created: " . AbstractUser::getUserCount() . "</em></p>";


  //Catches and displays any exceptions (e.g., invalid input).
  //Escapes error message to prevent XSS.
} catch (\Exception $e) {
    echo "<p style='color:red;'>Error: " . htmlspecialchars($e->getMessage()) . "</p>";
    echo "<a href='index.html'>Go back to form</a>";
}


