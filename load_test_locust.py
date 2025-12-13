#!/usr/bin/env python3
"""
Load Testing Script for JWT Authentication System using Locust
"""

import time
import random
import json
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
import statistics
import csv
import os

from locust import HttpUser, task, between, events
from locust.runners import MasterRunner, WorkerRunner
from faker import Faker

# Global test configuration
TEST_CONFIG = {
    "base_url": "http://localhost:8080",
    "test_duration": 300,  # 5 minutes
    "spawn_rate": 10,  # users per second
    "num_users": 100,  # total concurrent users
    "think_time_min": 0.5,  # seconds
    "think_time_max": 2.0,  # seconds
    "test_users": 1000,  # total test users to create
}

@dataclass
class TestUser:
    """Test user data"""
    username: str
    password: str
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    user_id: Optional[str] = None

class TestDataStore:
    """Shared test data storage"""
    def __init__(self):
        self.test_users: List[TestUser] = []
        self.active_tokens: List[str] = []
        self.user_counter = 0
        self.faker = Faker()
        
    def generate_test_user(self) -> TestUser:
        """Generate a random test user"""
        self.user_counter += 1
        username = f"loadtest_user_{self.user_counter}_{int(time.time())}"
        password = self.faker.password(length=12)
        return TestUser(username=username, password=password)
    
    def add_user(self, user: TestUser):
        """Add a user to the store"""
        self.test_users.append(user)
        if user.access_token:
            self.active_tokens.append(user.access_token)
    
    def get_random_user(self) -> Optional[TestUser]:
        """Get a random user with tokens"""
        users_with_tokens = [u for u in self.test_users if u.access_token]
        return random.choice(users_with_tokens) if users_with_tokens else None
    
    def cleanup_expired_users(self, max_age_seconds: int = 3600):
        """Clean up old test users"""
        current_time = time.time()
        self.test_users = [
            u for u in self.test_users 
            if not hasattr(u, 'created_at') or 
            (current_time - u.created_at) < max_age_seconds
        ]

# Global test data store
test_data = TestDataStore()

class AuthenticationUser(HttpUser):
    """Locust user class for authentication load testing"""
    
    wait_time = between(
        TEST_CONFIG["think_time_min"], 
        TEST_CONFIG["think_time_max"]
    )
    
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.current_user: Optional[TestUser] = None
        self.test_phase = "register"  # register -> login -> protected -> refresh -> logout
        
    def on_start(self):
        """Called when a user starts"""
        # Initialize with a new test user
        self.current_user = test_data.generate_test_user()
        
    @task(10)
    def test_register(self):
        """Test user registration"""
        if not self.current_user:
            return
            
        payload = {
            "username": self.current_user.username,
            "password": self.current_user.password
        }
        
        with self.client.post(
            "/api/auth/register", 
            json=payload,
            catch_response=True
        ) as response:
            if response.status_code in [201, 409]:  # Created or already exists
                response.success()
                if response.status_code == 201:
                    # Mark this phase as done for this user
                    self.test_phase = "login"
            else:
                response.failure(f"Registration failed: {response.text}")
    
    @task(20)
    def test_login(self):
        """Test user login"""
        if not self.current_user or self.test_phase != "login":
            return
            
        payload = {
            "username": self.current_user.username,
            "password": self.current_user.password
        }
        
        with self.client.post(
            "/api/auth/login", 
            json=payload,
            catch_response=True
        ) as response:
            if response.status_code == 200:
                try:
                    data = response.json()
                    if data.get("success") and data.get("data"):
                        token_data = data["data"]
                        self.current_user.access_token = token_data.get("access_token")
                        self.current_user.refresh_token = token_data.get("refresh_token")
                        self.current_user.user_id = self._extract_user_id_from_token(
                            self.current_user.access_token
                        )
                        
                        # Store user in global test data
                        test_data.add_user(self.current_user)
                        self.test_phase = "protected"
                        response.success()
                    else:
                        response.failure(f"Login response missing tokens: {data}")
                except json.JSONDecodeError:
                    response.failure("Invalid JSON response")
            else:
                response.failure(f"Login failed: {response.text}")
    
    @task(30)
    def test_protected_route(self):
        """Test accessing protected route"""
        if not self.current_user or not self.current_user.access_token:
            return
            
        headers = {"Authorization": f"Bearer {self.current_user.access_token}"}
        
        with self.client.get(
            "/api/protected", 
            headers=headers,
            catch_response=True
        ) as response:
            if response.status_code == 200:
                try:
                    data = response.json()
                    if data.get("success"):
                        response.success()
                        
                        # Randomly move to refresh phase (simulate token expiration)
                        if random.random() < 0.1:  # 10% chance
                            self.test_phase = "refresh"
                    else:
                        response.failure(f"Protected route failed: {data}")
                except json.JSONDecodeError:
                    response.failure("Invalid JSON response")
            elif response.status_code == 401:
                # Token expired, move to refresh phase
                self.test_phase = "refresh"
                response.success()  # Mark as success since this is expected behavior
            else:
                response.failure(f"Protected route error: {response.text}")
    
    @task(15)
    def test_refresh_token(self):
        """Test token refresh"""
        if (not self.current_user or 
            not self.current_user.refresh_token or 
            self.test_phase != "refresh"):
            return
            
        payload = {
            "refresh_token": self.current_user.refresh_token
        }
        
        with self.client.post(
            "/api/auth/refresh", 
            json=payload,
            catch_response=True
        ) as response:
            if response.status_code == 200:
                try:
                    data = response.json()
                    if data.get("success") and data.get("data"):
                        token_data = data["data"]
                        self.current_user.access_token = token_data.get("access_token")
                        self.current_user.refresh_token = token_data.get("refresh_token")
                        self.test_phase = "protected"
                        response.success()
                    else:
                        response.failure(f"Refresh failed: {data}")
                except json.JSONDecodeError:
                    response.failure("Invalid JSON response")
            else:
                response.failure(f"Refresh error: {response.text}")
    
    @task(5)
    def test_logout(self):
        """Test logout"""
        if not self.current_user or not self.current_user.refresh_token:
            return
            
        # Randomly logout some users (5% chance)
        if random.random() > 0.05:
            return
            
        payload = {
            "refresh_token": self.current_user.refresh_token
        }
        
        with self.client.post(
            "/api/auth/logout", 
            json=payload,
            catch_response=True
        ) as response:
            if response.status_code == 200:
                # Clear user tokens
                self.current_user.access_token = None
                self.current_user.refresh_token = None
                self.test_phase = "login"  # Need to login again
                response.success()
            else:
                response.failure(f"Logout failed: {response.text}")
    
    @task(3)
    def test_error_scenarios(self):
        """Test error scenarios"""
        scenarios = [
            self._test_invalid_login,
            self._test_malformed_token,
            self._test_expired_token,
            self._test_rate_limiting
        ]
        
        # Randomly pick an error scenario
        scenario = random.choice(scenarios)
        scenario()
    
    def _test_invalid_login(self):
        """Test invalid login credentials"""
        payload = {
            "username": f"invalid_user_{int(time.time())}",
            "password": "wrong_password"
        }
        
        with self.client.post(
            "/api/auth/login", 
            json=payload,
            catch_response=True
        ) as response:
            # Should get 401 for invalid credentials
            if response.status_code == 401:
                response.success()
            else:
                response.failure(f"Expected 401, got {response.status_code}")
    
    def _test_malformed_token(self):
        """Test with malformed token"""
        headers = {"Authorization": "Bearer invalid_token_here"}
        
        with self.client.get(
            "/api/protected", 
            headers=headers,
            catch_response=True
        ) as response:
            # Should get 401 for invalid token
            if response.status_code == 401:
                response.success()
            else:
                response.failure(f"Expected 401 for invalid token, got {response.status_code}")
    
    def _test_expired_token(self):
        """Test with expired token (simulated)"""
        # Create a token that looks expired (not actually valid)
        expired_token = "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9." + \
                       "eyJzdWIiOiJ0ZXN0dXNlciIsInVzZXJfaWQiOiJ0ZXN0aWQiLCJ0b2tlbl90eXBlIjoiYWNjZXNzIiwiZXhwIjoxLCJpYXQiOjF9." + \
                       "fake_signature"
        
        headers = {"Authorization": f"Bearer {expired_token}"}
        
        with self.client.get(
            "/api/protected", 
            headers=headers,
            catch_response=True
        ) as response:
            if response.status_code == 401:
                response.success()
            else:
                response.failure(f"Expected 401 for expired token, got {response.status_code}")
    
    def _test_rate_limiting(self):
        """Test rapid requests to detect rate limiting"""
        for _ in range(5):  # Make 5 rapid requests
            with self.client.get("/api/protected", catch_response=True) as response:
                if response.status_code == 429:  # Too Many Requests
                    response.success()
                    break
            time.sleep(0.1)  # Small delay between rapid requests
    
    def _extract_user_id_from_token(self, token: str) -> Optional[str]:
        """Extract user_id from JWT token (without verification)"""
        try:
            # Simple base64 decoding for demonstration
            import base64
            parts = token.split('.')
            if len(parts) != 3:
                return None
            
            payload_encoded = parts[1]
            # Add padding if needed
            payload_encoded += '=' * ((4 - len(payload_encoded) % 4) % 4)
            
            payload_decoded = base64.urlsafe_b64decode(payload_encoded)
            payload = json.loads(payload_decoded)
            return payload.get('user_id')
        except:
            return None

# Custom event handlers for test setup and teardown
@events.init.add_listener
def on_locust_init(environment, **kwargs):
    """Initialize test data before test starts"""
    print("\n" + "="*80)
    print("INITIALIZING LOAD TEST")
    print(f"Target URL: {TEST_CONFIG['base_url']}")
    print(f"Concurrent Users: {TEST_CONFIG['num_users']}")
    print(f"Test Duration: {TEST_CONFIG['test_duration']} seconds")
    print(f"Spawn Rate: {TEST_CONFIG['spawn_rate']} users/second")
    print("="*80 + "\n")
    
    # Pre-create some test users
    print("Pre-creating test users...")
    for i in range(min(100, TEST_CONFIG["test_users"])):
        user = test_data.generate_test_user()
        test_data.test_users.append(user)
    
    print(f"Created {len(test_data.test_users)} test users")

@events.test_start.add_listener
def on_test_start(environment, **kwargs):
    """Called when test starts"""
    print("\n" + "="*80)
    print("TEST STARTED")
    print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*80 + "\n")

@events.test_stop.add_listener
def on_test_stop(environment, **kwargs):
    """Called when test stops"""
    print("\n" + "="*80)
    print("TEST STOPPED")
    print(f"End Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Total Test Users Created: {test_data.user_counter}")
    print(f"Active Users with Tokens: {len([u for u in test_data.test_users if u.access_token])}")
    print("="*80 + "\n")
    
    # Generate test report
    generate_test_report(environment)

def generate_test_report(environment):
    """Generate a comprehensive test report"""
    print("\n" + "="*80)
    print("TEST REPORT")
    print("="*80)
    
    if not environment.stats:
        print("No statistics available")
        return
    
    # Collect statistics by endpoint
    endpoints = {}
    for key, stats in environment.stats.entries.items():
        if stats.num_requests > 0:
            endpoint = key[1]  # Get the endpoint path
            if endpoint not in endpoints:
                endpoints[endpoint] = {
                    'total_requests': 0,
                    'total_failures': 0,
                    'response_times': [],
                    'response_codes': {}
                }
            
            endpoints[endpoint]['total_requests'] += stats.num_requests
            endpoints[endpoint]['total_failures'] += stats.num_failures
            endpoints[endpoint]['response_times'].extend(
                [stats.avg_response_time] * stats.num_requests
            )
            
            # Track response codes (simplified)
            if stats.last_request_timestamp:
                endpoints[endpoint]['response_codes'][stats.last_response_code] = \
                    endpoints[endpoint]['response_codes'].get(stats.last_response_code, 0) + stats.num_requests
    
    # Print endpoint statistics
    print("\nEndpoint Performance:")
    print("-" * 80)
    print(f"{'Endpoint':<25} {'Requests':>10} {'Failures':>10} {'Fail %':>8} {'Avg RT (ms)':>12}")
    print("-" * 80)
    
    total_requests = 0
    total_failures = 0
    
    for endpoint, data in sorted(endpoints.items()):
        total_requests += data['total_requests']
        total_failures += data['total_failures']
        failure_rate = (data['total_failures'] / data['total_requests'] * 100) if data['total_requests'] > 0 else 0
        
        # Calculate average response time
        avg_rt = statistics.mean(data['response_times']) if data['response_times'] else 0
        
        print(f"{endpoint:<25} {data['total_requests']:>10} {data['total_failures']:>10} "
              f"{failure_rate:>7.1f}% {avg_rt:>11.1f}")
    
    print("-" * 80)
    overall_failure_rate = (total_failures / total_requests * 100) if total_requests > 0 else 0
    print(f"{'TOTAL':<25} {total_requests:>10} {total_failures:>10} "
          f"{overall_failure_rate:>7.1f}%")
    
    # Response time percentiles
    print("\nResponse Time Percentiles (across all endpoints):")
    print("-" * 80)
    
    all_response_times = []
    for endpoint, data in endpoints.items():
        all_response_times.extend(data['response_times'])
    
    if all_response_times:
        percentiles = [50, 75, 90, 95, 99]
        print(f"{'Percentile':<15} {'Response Time (ms)':<20}")
        print("-" * 80)
        for p in percentiles:
            value = statistics.quantiles(all_response_times, n=100, method='inclusive')
            if p-1 < len(value):
                print(f"{p}%{'':<12} {value[p-1]:<19.1f}")
    
    # Throughput calculation
    test_duration = TEST_CONFIG['test_duration']
    if test_duration > 0:
        rps = total_requests / test_duration
        print(f"\nThroughput: {rps:.1f} requests/second")
    
    # Save detailed report to CSV
    save_detailed_report(endpoints)

def save_detailed_report(endpoints: Dict):
    """Save detailed report to CSV file"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"load_test_report_{timestamp}.csv"
    
    with open(filename, 'w', newline='') as csvfile:
        fieldnames = ['endpoint', 'total_requests', 'total_failures', 
                     'failure_rate', 'avg_response_time_ms', 'min_response_time_ms',
                     'max_response_time_ms', 'response_codes']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        
        writer.writeheader()
        for endpoint, data in endpoints.items():
            if data['response_times']:
                avg_rt = statistics.mean(data['response_times'])
                min_rt = min(data['response_times'])
                max_rt = max(data['response_times'])
            else:
                avg_rt = min_rt = max_rt = 0
            
            failure_rate = (data['total_failures'] / data['total_requests'] * 100) if data['total_requests'] > 0 else 0
            
            writer.writerow({
                'endpoint': endpoint,
                'total_requests': data['total_requests'],
                'total_failures': data['total_failures'],
                'failure_rate': f"{failure_rate:.1f}%",
                'avg_response_time_ms': f"{avg_rt:.1f}",
                'min_response_time_ms': f"{min_rt:.1f}",
                'max_response_time_ms': f"{max_rt:.1f}",
                'response_codes': json.dumps(data['response_codes'])
            })
    
    print(f"\nDetailed report saved to: {filename}")

# Custom runner for distributed testing
def setup_distributed_test():
    """Setup for distributed load testing"""
    @events.init.add_listener
    def on_locust_init_distributed(environment, **kwargs):
        if isinstance(environment.runner, MasterRunner):
            print("Running in master mode")
        elif isinstance(environment.runner, WorkerRunner):
            print(f"Running in worker mode: {environment.runner.worker_id}")

if __name__ == "__main__":
    # This allows running the script directly with Python
    import sys
    from locust import runners
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        if sys.argv[1] == "--help":
            print("\nLoad Testing Script for JWT Authentication System")
            print("="*60)
            print("\nUsage:")
            print("  python load_test_locust.py [options]")
            print("\nOptions:")
            print("  --help                    Show this help message")
            print("  --url BASE_URL            Set base URL (default: http://localhost:8080)")

