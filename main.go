package main

import (
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"io/ioutil"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/gin-gonic/gin"
	_ "github.com/go-sql-driver/mysql"
	"gopkg.in/yaml.v2"
)

// VULNERABILITY: Hardcoded secrets (CWE-798)
const (
	JWT_SECRET     = "super_secret_jwt_key_12345"
	ADMIN_PASSWORD = "admin123"
	DB_PASSWORD    = "password123"
	API_KEY        = "AKIA_FAKE_GO_KEY_FOR_TESTING_ONLY"
)

// User represents a user in the system
type User struct {
	ID       int    `json:"id"`
	Username string `json:"username"`
	Password string `json:"password"`
	Email    string `json:"email"`
	Role     string `json:"role"`
}

// In-memory user store
var users = []User{
	{ID: 1, Username: "admin", Password: "hashed_password", Email: "admin@example.com", Role: "admin"},
	{ID: 2, Username: "user", Password: "hashed_password", Email: "user@example.com", Role: "user"},
}

func main() {
	// VULNERABILITY: Debug mode enabled in production
	gin.SetMode(gin.DebugMode)

	router := gin.Default()

	// VULNERABILITY: Insecure CORS configuration (CWE-942)
	router.Use(func(c *gin.Context) {
		c.Writer.Header().Set("Access-Control-Allow-Origin", "*")
		c.Writer.Header().Set("Access-Control-Allow-Methods", "*")
		c.Writer.Header().Set("Access-Control-Allow-Headers", "*")
		c.Writer.Header().Set("Access-Control-Allow-Credentials", "true")
		c.Next()
	})

	router.GET("/", indexHandler)
	router.POST("/api/login", loginHandler)
	router.GET("/api/exec", execHandler)
	router.GET("/api/files", getFileHandler)
	router.POST("/api/upload", uploadHandler)
	router.GET("/api/search", searchHandler)
	router.GET("/api/proxy", proxyHandler)
	router.POST("/api/evaluate", evaluateHandler)
	router.DELETE("/api/admin/users/:id", deleteUserHandler)
	router.GET("/api/users/:id", getUserHandler)
	router.POST("/api/parse-xml", parseXMLHandler)
	router.POST("/api/parse-yaml", parseYAMLHandler)
	router.POST("/api/register", registerHandler)
	router.GET("/api/debug", debugHandler)
	router.GET("/api/token", tokenHandler)
	router.GET("/redirect", redirectHandler)
	router.POST("/api/hash", hashHandler)
	router.GET("/health", healthHandler)

	// VULNERABILITY: Running on all interfaces without TLS
	router.Run("0.0.0.0:8080")
}

func indexHandler(c *gin.Context) {
	html := `
	<html>
	<head><title>Vulnerable Go App</title></head>
	<body>
		<h1>Intentionally Vulnerable Go/Gin Application</h1>
		<p>This application contains numerous security vulnerabilities for testing purposes.</p>
		<h2>Available Endpoints:</h2>
		<ul>
			<li>POST /api/login - SQL Injection</li>
			<li>GET /api/exec?cmd=ls - Command Injection</li>
			<li>GET /api/files?filename=test.txt - Path Traversal</li>
			<li>POST /api/upload - Unrestricted File Upload</li>
			<li>GET /api/search?query=test - XSS</li>
			<li>GET /api/proxy?url=http://example.com - SSRF</li>
			<li>POST /api/evaluate - Code Execution</li>
			<li>DELETE /api/admin/users/:id - Missing Authentication</li>
			<li>GET /api/users/:id - IDOR</li>
			<li>POST /api/parse-xml - XXE Injection</li>
			<li>POST /api/parse-yaml - YAML Deserialization</li>
			<li>POST /api/register - Mass Assignment</li>
			<li>GET /api/debug - Sensitive Data Exposure</li>
			<li>GET /redirect?url= - Open Redirect</li>
		</ul>
	</body>
	</html>
	`
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(html))
}

// VULNERABILITY: SQL Injection (CWE-89)
func loginHandler(c *gin.Context) {
	var credentials struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	c.BindJSON(&credentials)

	// Vulnerable: Direct string concatenation simulating SQL injection
	query := fmt.Sprintf("SELECT * FROM users WHERE username = '%s' AND password = '%s'",
		credentials.Username, credentials.Password)
	fmt.Println("Query:", query) // This would be vulnerable in real SQL

	for _, user := range users {
		if user.Username == credentials.Username {
			// VULNERABILITY: Weak JWT with predictable secret
			token := fmt.Sprintf("fake_jwt_token_%s_%d", user.Username, time.Now().Unix())
			c.JSON(http.StatusOK, gin.H{
				"success": true,
				"token":   token,
				"user":    user,
			})
			return
		}
	}

	c.JSON(http.StatusUnauthorized, gin.H{
		"success": false,
		"message": "Invalid credentials",
	})
}

// VULNERABILITY: Command Injection (CWE-78)
func execHandler(c *gin.Context) {
	cmd := c.Query("cmd")

	// Vulnerable: User input directly in shell command
	output, err := exec.Command("sh", "-c", cmd).CombinedOutput()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"output":  string(output),
	})
}

// VULNERABILITY: Path Traversal (CWE-22)
func getFileHandler(c *gin.Context) {
	filename := c.Query("filename")

	// Vulnerable: No sanitization of file path
	filePath := filepath.Join("./uploads", filename)
	content, err := ioutil.ReadFile(filePath)
	if err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "File not found"})
		return
	}

	c.JSON(http.StatusOK, gin.H{"content": string(content)})
}

// VULNERABILITY: Unrestricted File Upload (CWE-434)
func uploadHandler(c *gin.Context) {
	file, header, err := c.Request.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "No file uploaded"})
		return
	}
	defer file.Close()

	// Vulnerable: No file type validation, no size limits
	filename := header.Filename
	uploadPath := filepath.Join("./uploads", filename)

	out, err := os.Create(uploadPath)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer out.Close()

	io.Copy(out, file)

	c.JSON(http.StatusOK, gin.H{
		"success":  true,
		"filename": filename,
		"path":     uploadPath,
	})
}

// VULNERABILITY: Cross-Site Scripting (XSS) (CWE-79)
func searchHandler(c *gin.Context) {
	query := c.Query("query")

	// Vulnerable: Reflects user input without sanitization
	html := fmt.Sprintf("<h1>Search Results for: %s</h1>", query)
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(html))
}

// VULNERABILITY: Server-Side Request Forgery (SSRF) (CWE-918)
func proxyHandler(c *gin.Context) {
	url := c.Query("url")

	// Vulnerable: No URL validation, allows internal network access
	resp, err := http.Get(url)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	defer resp.Body.Close()

	body, _ := ioutil.ReadAll(resp.Body)

	c.JSON(http.StatusOK, gin.H{
		"data":   string(body),
		"status": resp.StatusCode,
	})
}

// VULNERABILITY: Code Execution (CWE-94)
func evaluateHandler(c *gin.Context) {
	var request struct {
		Expression string `json:"expression"`
	}
	c.BindJSON(&request)

	// Vulnerable: Would execute arbitrary code in real implementation
	c.JSON(http.StatusOK, gin.H{
		"warning": "Would execute: " + request.Expression,
		"result":  "Execution simulated (dangerous in real implementation)",
	})
}

// VULNERABILITY: Missing Authentication (CWE-862)
func deleteUserHandler(c *gin.Context) {
	id := c.Param("id")

	// Vulnerable: No authentication or authorization check!
	var newUsers []User
	for _, user := range users {
		if fmt.Sprint(user.ID) != id {
			newUsers = append(newUsers, user)
		}
	}
	users = newUsers

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"message": "User deleted",
	})
}

// VULNERABILITY: Insecure Direct Object Reference (IDOR) (CWE-639)
func getUserHandler(c *gin.Context) {
	id := c.Param("id")

	// Vulnerable: No authorization check - any user can view any user's data
	for _, user := range users {
		if fmt.Sprint(user.ID) == id {
			c.JSON(http.StatusOK, user)
			return
		}
	}

	c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
}

// VULNERABILITY: XML External Entity (XXE) Injection (CWE-611)
func parseXMLHandler(c *gin.Context) {
	var xmlData struct {
		XMLContent string `json:"xmlContent"`
	}
	c.BindJSON(&xmlData)

	// Vulnerable: XML parser without XXE protection
	var result map[string]interface{}
	err := xml.Unmarshal([]byte(xmlData.XMLContent), &result)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"result": "XML parsed successfully"})
}

// VULNERABILITY: YAML Deserialization (CWE-502)
func parseYAMLHandler(c *gin.Context) {
	var request struct {
		YAMLContent string `json:"yamlContent"`
	}
	c.BindJSON(&request)

	// Vulnerable: YAML parsing can execute arbitrary code
	var parsed interface{}
	err := yaml.Unmarshal([]byte(request.YAMLContent), &parsed)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	c.JSON(http.StatusOK, gin.H{"result": parsed})
}

// VULNERABILITY: Mass Assignment (CWE-915)
func registerHandler(c *gin.Context) {
	var userData User
	c.BindJSON(&userData)

	// Vulnerable: Directly assigning all properties from user input
	userData.ID = len(users) + 1 // Attacker could override this too
	users = append(users, userData)

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"user":    userData,
	})
}

// VULNERABILITY: Sensitive Data Exposure (CWE-200)
func debugHandler(c *gin.Context) {
	// Vulnerable: Exposes sensitive environment variables and secrets
	c.JSON(http.StatusOK, gin.H{
		"environment":    os.Environ(),
		"jwt_secret":     JWT_SECRET,
		"admin_password": ADMIN_PASSWORD,
		"db_password":    DB_PASSWORD,
		"api_key":        API_KEY,
		"users":          users,
	})
}

// VULNERABILITY: Insecure Randomness (CWE-330)
func tokenHandler(c *gin.Context) {
	// Vulnerable: math/rand is not cryptographically secure
	rand.Seed(time.Now().UnixNano())
	token := ""
	for i := 0; i < 16; i++ {
		token += string('a' + rand.Intn(26))
	}

	c.JSON(http.StatusOK, gin.H{"token": token})
}

// VULNERABILITY: Open Redirect (CWE-601)
func redirectHandler(c *gin.Context) {
	url := c.Query("url")

	// Vulnerable: No validation of redirect URL
	c.Redirect(http.StatusFound, url)
}

// VULNERABILITY: Weak Cryptography (CWE-327)
func hashHandler(c *gin.Context) {
	var request struct {
		Password string `json:"password"`
	}
	c.BindJSON(&request)

	// Vulnerable: Using weak hash algorithm (MD5)
	hasher := md5.New()
	hasher.Write([]byte(request.Password))
	hash := hex.EncodeToString(hasher.Sum(nil))

	c.JSON(http.StatusOK, gin.H{
		"hash":      hash,
		"algorithm": "MD5",
	})
}

func healthHandler(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"status":          "running",
		"vulnerabilities": "many",
	})
}
