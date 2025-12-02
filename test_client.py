#!/usr/bin/env python3
"""
Python Client for Testing Rust JWT Authentication Service
"""

import requests
import json
import time
import sys
from typing import Optional, Dict, Any
from dataclasses import dataclass

@dataclass
class TestResult:
    """Test result container"""
    name: str
    success: bool
    message: str
    data: Optional[Dict] = None
    response_time: Optional[float] = None

class JWTAuthClient:
    """Client for testing JWT authentication service"""
    
    def __init__(self, base_url: str = "http://localhost:8080"):
        self.base_url = base_url.rstrip('/')
        self.session = requests.Session()
        self.token = None
        self.current_user = None
        
    def print_request(self, method: str, url: str, data: Optional[Dict] = None, headers: Optional[Dict] = None):
        """Print request details"""
        print(f"\n{'='*60}")
        print(f"REQUEST: {method} {url}")
        if headers:
            print(f"Headers: {headers}")
        if data:
            print(f"Body: {json.dumps(data, indent=2)}")
        print(f"{'='*60}")
    
    def print_response(self, response: requests.Response, response_time: float):
        """Print response details"""
        print(f"Response Time: {response_time:.3f}s")
        print(f"Status Code: {response.status_code}")
        try:
            response_data = response.json()
            print(f"Response Body: {json.dumps(response_data, indent=2)}")
        except:
            print(f"Response Text: {response.text}")
        print(f"{'='*60}")
    
    def make_request(self, method: str, endpoint: str, data: Optional[Dict] = None, 
                     headers: Optional[Dict] = None, auth_required: bool = False) -> requests.Response:
        """Make HTTP request with timing and logging"""
        url = f"{self.base_url}{endpoint}"
        
        # Add authorization header if token exists and auth is required
        request_headers = headers or {}
        if auth_required and self.token:
            request_headers['Authorization'] = f"Bearer {self.token}"
        
        self.print_request(method, url, data, request_headers)
        
        start_time = time.time()
        
        try:
            if method.upper() == 'GET':
                response = self.session.get(url, headers=request_headers, timeout=10)
            elif method.upper() == 'POST':
                response = self.session.post(url, json=data, headers=request_headers, timeout=10)
            else:
                raise ValueError(f"Unsupported method: {method}")
                
            response_time = time.time() - start_time
            self.print_response(response, response_time)
            
            return response
            
        except requests.exceptions.RequestException as e:
            response_time = time.time() - start_time
            print(f"Request failed: {str(e)}")
            print(f"Response Time: {response_time:.3f}s")
            print(f"{'='*60}")
            raise
    
    def register_user(self, username: str, password: str) -> TestResult:
        """Test user registration"""
        try:
            data = {
                "username": username,
                "password": password
            }
            
            response = self.make_request('POST', '/api/auth/register', data)
            
            if response.status_code == 201:
                return TestResult(
                    name="User Registration",
                    success=True,
                    message=f"User '{username}' registered successfully",
                    data=response.json(),
                    response_time=response.elapsed.total_seconds()
                )
            else:
                return TestResult(
                    name="User Registration",
                    success=False,
                    message=f"Failed to register user: {response.text}",
                    data=response.json() if response.text else None,
                    response_time=response.elapsed.total_seconds()
                )
                
        except Exception as e:
            return TestResult(
                name="User Registration",
                success=False,
                message=f"Error during registration: {str(e)}"
            )
    
    def login(self, username: str, password: str) -> TestResult:
        """Test user login"""
        try:
            data = {
                "username": username,
                "password": password
            }
            
            response = self.make_request('POST', '/api/auth/login', data)
            
            if response.status_code == 200:
                response_data = response.json()
                if response_data.get('success') and response_data.get('data', {}).get('token'):
                    self.token = response_data['data']['token']
                    self.current_user = username
                    return TestResult(
                        name="User Login",
                        success=True,
                        message=f"User '{username}' logged in successfully",
                        data=response_data,
                        response_time=response.elapsed.total_seconds()
                    )
                else:
                    return TestResult(
                        name="User Login",
                        success=False,
                        message="Login response missing token",
                        data=response_data,
                        response_time=response.elapsed.total_seconds()
                    )
            else:
                return TestResult(
                    name="User Login",
                    success=False,
                    message=f"Login failed: {response.text}",
                    data=response.json() if response.text else None,
                    response_time=response.elapsed.total_seconds()
                )
                
        except Exception as e:
            return TestResult(
                name="User Login",
                success=False,
                message=f"Error during login: {str(e)}"
            )
    
    def access_protected_route(self) -> TestResult:
        """Test accessing protected route"""
        if not self.token:
            return TestResult(
                name="Protected Route Access",
                success=False,
                message="No authentication token available"
            )
        
        try:
            response = self.make_request('GET', '/api/protected', auth_required=True)
            
            if response.status_code == 200:
                return TestResult(
                    name="Protected Route Access",
                    success=True,
                    message="Successfully accessed protected route",
                    data=response.json(),
                    response_time=response.elapsed.total_seconds()
                )
            else:
                return TestResult(
                    name="Protected Route Access",
                    success=False,
                    message=f"Access denied: {response.text}",
                    data=response.json() if response.text else None,
                    response_time=response.elapsed.total_seconds()
                )
                
        except Exception as e:
            return TestResult(
                name="Protected Route Access",
                success=False,
                message=f"Error accessing protected route: {str(e)}"
            )
    
    def test_invalid_token(self) -> TestResult:
        """Test accessing protected route with invalid token"""
        invalid_token = "invalid.token.here"
        
        try:
            headers = {'Authorization': f'Bearer {invalid_token}'}
            response = self.session.get(f"{self.base_url}/api/protected", headers=headers, timeout=10)
            
            print(f"\n{'='*60}")
            print(f"TEST: Access with invalid token")
            print(f"Token: {invalid_token}")
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.text}")
            print(f"{'='*60}")
            
            if response.status_code in [401, 403]:
                return TestResult(
                    name="Invalid Token Test",
                    success=True,
                    message="Invalid token correctly rejected",
                    data={"status_code": response.status_code, "response": response.text},
                    response_time=response.elapsed.total_seconds()
                )
            else:
                return TestResult(
                    name="Invalid Token Test",
                    success=False,
                    message=f"Invalid token was not properly rejected (status: {response.status_code})",
                    data={"status_code": response.status_code, "response": response.text},
                    response_time=response.elapsed.total_seconds()
                )
                
        except Exception as e:
            return TestResult(
                name="Invalid Token Test",
                success=False,
                message=f"Error testing invalid token: {str(e)}"
            )
    
    def test_no_token(self) -> TestResult:
        """Test accessing protected route without token"""
        try:
            response = self.session.get(f"{self.base_url}/api/protected", timeout=10)
            
            print(f"\n{'='*60}")
            print(f"TEST: Access without token")
            print(f"Status Code: {response.status_code}")
            print(f"Response: {response.text}")
            print(f"{'='*60}")
            
            if response.status_code in [401, 403]:
                return TestResult(
                    name="No Token Test",
                    success=True,
                    message="Missing token correctly rejected",
                    data={"status_code": response.status_code, "response": response.text},
                    response_time=response.elapsed.total_seconds()
                )
            else:
                return TestResult(
                    name="No Token Test",
                    success=False,
                    message=f"Missing token was not properly rejected (status: {response.status_code})",
                    data={"status_code": response.status_code, "response": response.text},
                    response_time=response.elapsed.total_seconds()
                )
                
        except Exception as e:
            return TestResult(
                name="No Token Test",
                success=False,
                message=f"Error testing no token: {str(e)}"
            )
    
    def decode_token(self) -> Optional[Dict]:
        """Decode JWT token (without verification for testing)"""
        if not self.token:
            print("No token available to decode")
            return None
        
        try:
            # Simple base64 decoding for demonstration
            # Note: This doesn't verify the signature, just shows the payload
            import base64
            import json as json_module
            
            parts = self.token.split('.')
            if len(parts) != 3:
                print("Invalid JWT format")
                return None
            
            # Decode the payload (second part)
            payload_encoded = parts[1]
            # Add padding if needed
            payload_encoded += '=' * ((4 - len(payload_encoded) % 4) % 4)
            
            payload_decoded = base64.urlsafe_b64decode(payload_encoded)
            payload_json = json_module.loads(payload_decoded)
            
            print(f"\n{'='*60}")
            print("JWT TOKEN DECODED (without verification):")
            print(f"Token: {self.token[:50]}...")
            print(f"Payload: {json.dumps(payload_json, indent=2)}")
            print(f"{'='*60}")
            
            return payload_json
            
        except Exception as e:
            print(f"Error decoding token: {str(e)}")
            return None

class TestRunner:
    """Run comprehensive tests"""
    
    def __init__(self, client: JWTAuthClient):
        self.client = client
        self.test_results = []
    
    def run_test(self, test_func, *args, **kwargs) -> TestResult:
        """Run a single test and store result"""
        print(f"\n{'#'*80}")
        print(f"RUNNING TEST: {test_func.__name__.replace('_', ' ').title()}")
        print(f"{'#'*80}")
        
        result = test_func(*args, **kwargs)
        self.test_results.append(result)
        
        print(f"\nTEST RESULT: {'✓ PASS' if result.success else '✗ FAIL'}")
        print(f"Message: {result.message}")
        if result.response_time:
            print(f"Response Time: {result.response_time:.3f}s")
        
        return result
    
    def run_comprehensive_test(self, username: str = "testuser", password: str = "password123"):
        """Run a comprehensive test sequence"""
        print(f"\n{'*'*80}")
        print(f"STARTING COMPREHENSIVE TEST SUITE")
        print(f"Target Server: {self.client.base_url}")
        print(f"Test User: {username}")
        print(f"{'*'*80}")
        
        # Test 1: Try to access protected route without token
        self.run_test(self.client.test_no_token)
        
        # Test 2: Try to access with invalid token
        self.run_test(self.client.test_invalid_token)
        
        # Test 3: Register new user
        reg_result = self.run_test(self.client.register_user, username, password)
        
        if not reg_result.success and "already exists" in reg_result.message.lower():
            print(f"User already exists, trying to login...")
        
        # Test 4: Login with valid credentials
        login_result = self.run_test(self.client.login, username, password)
        
        if login_result.success:
            # Test 5: Decode token
            self.client.decode_token()
            
            # Test 6: Access protected route with valid token
            self.run_test(self.client.access_protected_route)
            
            # Test 7: Try duplicate registration
            dup_username = f"{username}_dup"
            self.run_test(self.client.register_user, dup_username, password)
            self.run_test(self.client.register_user, dup_username, password)  # Should fail
            
            # Test 8: Test invalid login
            self.run_test(self.client.login, "nonexistent", "wrongpassword")
            
            # Test 9: Test weak password
            self.run_test(self.client.register_user, f"{username}_short", "123")
        
        # Print summary
        self.print_summary()
    
    def print_summary(self):
        """Print test summary"""
        print(f"\n{'*'*80}")
        print("TEST SUMMARY")
        print(f"{'*'*80}")
        
        total = len(self.test_results)
        passed = sum(1 for r in self.test_results if r.success)
        failed = total - passed
        
        print(f"Total Tests: {total}")
        print(f"Passed: {passed}")
        print(f"Failed: {failed}")
        print(f"Success Rate: {(passed/total*100):.1f}%")
        
        if failed > 0:
            print(f"\nFailed Tests:")
            for result in self.test_results:
                if not result.success:
                    print(f"  - {result.name}: {result.message}")
        
        # Calculate average response time
        valid_times = [r.response_time for r in self.test_results if r.response_time]
        if valid_times:
            avg_time = sum(valid_times) / len(valid_times)
            print(f"\nAverage Response Time: {avg_time:.3f}s")
            print(f"Maximum Response Time: {max(valid_times):.3f}s")
            print(f"Minimum Response Time: {min(valid_times):.3f}s")

def health_check(base_url: str = "http://localhost:8080") -> bool:
    """Check if server is running"""
    try:
        response = requests.get(f"{base_url.rstrip('/')}/api/protected", timeout=5)
        # We expect 401 (unauthorized) which means server is running
        return response.status_code == 401
    except requests.exceptions.RequestException:
        return False

def interactive_mode(client: JWTAuthClient):
    """Interactive testing mode"""
    print("\n" + "="*80)
    print("INTERACTIVE JWT AUTH TEST CLIENT")
    print("="*80)
    
    while True:
        print("\nOptions:")
        print("1. Register new user")
        print("2. Login")
        print("3. Access protected route")
        print("4. Decode current token")
        print("5. Test invalid token")
        print("6. Test no token")
        print("7. Run comprehensive test")
        print("8. Exit")
        
        choice = input("\nSelect option (1-8): ").strip()
        
        if choice == '1':
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            result = client.register_user(username, password)
            print(f"\nResult: {'Success' if result.success else 'Failed'}")
            print(f"Message: {result.message}")
            
        elif choice == '2':
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            result = client.login(username, password)
            print(f"\nResult: {'Success' if result.success else 'Failed'}")
            print(f"Message: {result.message}")
            if result.success:
                print(f"Token received: {client.token[:50]}...")
                
        elif choice == '3':
            result = client.access_protected_route()
            print(f"\nResult: {'Success' if result.success else 'Failed'}")
            print(f"Message: {result.message}")
            
        elif choice == '4':
            client.decode_token()
            
        elif choice == '5':
            result = client.test_invalid_token()
            print(f"\nResult: {'Success' if result.success else 'Failed'}")
            print(f"Message: {result.message}")
            
        elif choice == '6':
            result = client.test_no_token()
            print(f"\nResult: {'Success' if result.success else 'Failed'}")
            print(f"Message: {result.message}")
            
        elif choice == '7':
            username = input("Test username (default: testuser): ").strip() or "testuser"
            password = input("Test password (default: password123): ").strip() or "password123"
            runner = TestRunner(client)
            runner.run_comprehensive_test(username, password)
            
        elif choice == '8':
            print("Goodbye!")
            break
            
        else:
            print("Invalid choice. Please try again.")

def main():
    """Main entry point"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Test Rust JWT Authentication Service')
    parser.add_argument('--url', default='http://localhost:8080', 
                       help='Base URL of the authentication service')
    parser.add_argument('--interactive', action='store_true',
                       help='Run in interactive mode')
    parser.add_argument('--comprehensive', action='store_true',
                       help='Run comprehensive test suite')
    parser.add_argument('--register', nargs=2, metavar=('USERNAME', 'PASSWORD'),
                       help='Register a new user')
    parser.add_argument('--login', nargs=2, metavar=('USERNAME', 'PASSWORD'),
                       help='Login with credentials')
    parser.add_argument('--protected', action='store_true',
                       help='Access protected route')
    
    args = parser.parse_args()
    
    # Check server health
    print(f"Connecting to server at {args.url}...")
    if not health_check(args.url):
        print(f"ERROR: Server at {args.url} is not responding or not running.")
        print("Make sure your Rust server is running with: cargo run")
        sys.exit()
