import bcrypt
import os

# -----------------------------
# USER DATA FILE
# -----------------------------
# Full path to users.txt in DATA folder
User_data_file = os.path.join(os.path.dirname(__file__), '..', '..', 'DATA', 'users.txt')

# -----------------------------
# PASSWORD HANDLING
# -----------------------------
def hash_password(pwd):
    """Hash a plaintext password."""
    return bcrypt.hashpw(pwd.encode(), bcrypt.gensalt()).decode()

def verify_password(plain_text_password, hashed_password):
    """Check if entered password matches stored hash."""
    return bcrypt.checkpw(plain_text_password.encode(), hashed_password.encode())

# -----------------------------
# USER FUNCTIONS
# -----------------------------
def user_exists(name):
    """Check if a username already exists."""
    try:
        with open(User_data_file, 'r') as f:
            for u in f:
                line = u.strip()
                if not line or ',' not in line:  # skip blank/malformed lines
                    continue
                stored_name, _ = line.split(',', 1)
                if stored_name == name:
                    return True
        return False
    except FileNotFoundError:
        return False

def register_user(name, pwd):
    """Register a new user with hashed password."""
    if user_exists(name):
        return False
    hashed = hash_password(pwd)
    with open(User_data_file, 'a') as f:
        f.write(f"{name},{hashed}\n")
    return True

def login_user(name, pwd):
    """Login a user by verifying password."""
    try:
        with open(User_data_file, 'r') as f:
            for u in f:
                line = u.strip()
                if not line or ',' not in line:  # skip blank/malformed lines
                    continue
                stored_name, stored_hash = line.split(',', 1)
                if stored_name == name:
                    if verify_password(pwd, stored_hash):
                        print(f"Welcome, {name}!")
                        return True
                    else:
                        print("Incorrect password")
                        return False
        print("Username not found")
        return False
    except FileNotFoundError:
        print("No users registered yet")
        return False

# -----------------------------
# VALIDATION FUNCTIONS
# -----------------------------
def validate_username(username):
    if not username or len(username) < 3:
        return False, "Username must be at least 3 characters long"
    if not username.replace("_","").isalnum():
        return False, "Username can only contain letters, numbers, underscores"
    return True, ""

def validate_password(password):
    if len(password) < 6:
        return False, "Password must be at least 6 characters"
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one number"
    if not any(c.isupper() for c in password):
        return False, "Password must contain at least one uppercase letter"
    if not any(c.islower() for c in password):
        return False, "Password must contain at least one lowercase letter"
    return True, ""

# -----------------------------
# MAIN MENU
# -----------------------------
def display_menu():
    print("\n" + "="*50)
    print(" MULTI-DOMAIN INTELLIGENCE PLATFORM")
    print(" Secure Authentication System")
    print("="*50)
    print("\n[1] Register a new user")
    print("[2] Login")
    print("[3] Exit")
    print("-"*50)

def main():
    print("\nWelcome to the Week 7 Authentication System!")

    while True:
        display_menu()
        choice = input("\nPlease select an option (1-3): ").strip()

        if choice == '1':
            print("\n--- USER REGISTRATION ---")
            username = input("Enter a username: ").strip()
            is_valid, error_msg = validate_username(username)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            password = input("Enter a password: ").strip()
            is_valid, error_msg = validate_password(password)
            if not is_valid:
                print(f"Error: {error_msg}")
                continue

            password_confirm = input("Confirm password: ").strip()
            if password != password_confirm:
                print("Error: Passwords do not match.")
                continue

            if register_user(username, password):
                print("User registered successfully!")
            else:
                print("Error: Username already exists.")

        elif choice == '2':
            print("\n--- USER LOGIN ---")
            username = input("Enter your username: ").strip()
            password = input("Enter your password: ").strip()
            if login_user(username, password):
                print("\nYou are now logged in.")
            else:
                print("\nLogin failed.")

            input("\nPress Enter to return to main menu...")

        elif choice == '3':
            print("\nThank you for using the authentication system. Exiting...")
            break
        else:
            print("\nError: Invalid option. Please select 1, 2, or 3.")

if __name__ == "__main__":
    main()
