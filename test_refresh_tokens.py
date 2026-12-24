#!/usr/bin/env python3
"""
Test script for refresh token functionality
"""

import requests
import json
import time

BASE_URL = "http://localhost:8080"

def print_response(response, endpoint):
    print(f"\n{'='*60}")
    print(f"Endpoint: {endpoint}")
    print(f"Status: {response.status_code}")
    print(f"Response: {json.dumps(response.json(), indent=2)}")
    print(f"{'='*60}")

def test_refresh_token_flow():
    """Test the complete refresh token flow"""
    
    print("Testing Refresh Token Flow")
    print("="*60)
    
    # 1. Register a user
    print("\n1. Registering user...")
    user_data = {
        "username": "refresh_test_user",
        "password": "password123"
    }
    response = requests.post(f"{BASE_URL}/api/auth/register", json=user_data)
    print_response(response, "/api/auth/register")
    
    # 2. Login (get access and refresh tokens)
    print("\n2. Logging in...")
    response = requests.post(f"{BASE_URL}/api/auth/login", json=user_data)
    print_response(response, "/api/auth/login")
    
    if response.status_code != 200:
        print("Login failed, exiting...")
        return
    
    login_data = response.json()['data']
    access_token = login_data['access_token']
    refresh_token = login_data['refresh_token']
    
    print(f"Access Token: {access_token[:50]}...")
    print(f"Refresh Token: {refresh_token[:50]}...")
    
    # 3. Access protected route with access token
    print("\n3. Accessing protected route...")
    headers = {'Authorization': f'Bearer {access_token}'}
    response = requests.get(f"{BASE_URL}/api/protected", headers=headers)
    print_response(response, "/api/protected")
    
    # 4. Wait and simulate token expiration (in real scenario, wait 15+ minutes)
    print("\n4. Simulating token refresh...")
    print("(In real scenario, access token would expire after 15 minutes)")
    
    refresh_data = {
        "refresh_token": refresh_token
    }
    response = requests.post(f"{BASE_URL}/api/auth/refresh", json=refresh_data)
    print_response(response, "/api/auth/refresh")
    
    if response.status_code != 200:
        print("Token refresh failed")
        return
    
    refresh_data = response.json()['data']
    new_access_token = refresh_data['access_token']
    new_refresh_token = refresh_data['refresh_token']
    
    print(f"New Access Token: {new_access_token[:50]}...")
    print(f"New Refresh Token: {new_refresh_token[:50]}...")
    
    # 5. Access protected route with new access token
    print("\n5. Accessing protected route with new token...")
    headers = {'Authorization': f'Bearer {new_access_token}'}
    response = requests.get(f"{BASE_URL}/api/protected", headers=headers)
    print_response(response, "/api/protected")
    
    # 6. Logout (revoke refresh token)
    print("\n6. Logging out...")
    logout_data = {
        "refresh_token": new_refresh_token
    }
    response = requests.post(f"{BASE_URL}/api/auth/logout", json=logout_data)
    print_response(response, "/api/auth/logout")
    
    # 7. Try to refresh with revoked token (should fail)
    print("\n7. Trying to refresh with revoked token (should fail)...")
    response = requests.post(f"{BASE_URL}/api/auth/refresh", json=logout_data)
    print_response(response, "/api/auth/refresh (with revoked token)")
    
    # 8. Test logout-all endpoint
    print("\n8. Testing logout-all endpoint...")
    
    # First login again
    response = requests.post(f"{BASE_URL}/api/auth/login", json=user_data)
    login_data = response.json()['data']
    access_token = login_data['access_token']
    
    # Use access token to logout from all devices
    headers = {'Authorization': f'Bearer {access_token}'}
    response = requests.post(f"{BASE_URL}/api/logout-all", headers=headers)
    print_response(response, "/api/logout-all")
    
    # 9. Test error scenarios
    print("\n9. Testing error scenarios...")
    
    # Invalid refresh token
    print("\n  a) Invalid refresh token:")
    response = requests.post(f"{BASE_URL}/api/auth/refresh", json={"refresh_token": "invalid_token"})
    print(f"    Status: {response.status_code}")
    
    # Empty refresh token
    print("\n  b) Empty refresh token:")
    response = requests.post(f"{BASE_URL}/api/auth/refresh", json={"refresh_token": ""})
    print(f"    Status: {response.status_code}")
    
    # Invalid logout token
    print("\n  c) Invalid logout token:")
    response = requests.post(f"{BASE_URL}/api/auth/logout", json={"refresh_token": "invalid_token"})
    print(f"    Status: {response.status_code}")
    
    print("\n" + "="*60)
    print("Refresh token flow test completed!")

if __name__ == "__main__":
    test_refresh_token_flow()
