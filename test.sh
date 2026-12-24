username=$1
# test registration
echo "Testing registration"
curl -X POST localhost:8080/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username":"ostiness","password":"ostiness"}'

# login token
curl -s -X POST localhost:8080/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"ostiness","password":"ostiness"}' 
