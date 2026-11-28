import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * LibraTrack Admin server.
 * Serves the HTML pages and handles login (with sessions), the dashboard, books, students,
 * borrow, return, undo, the waitlist, and reports. Data is saved to CSV files.
 *
 * Run from the folder that contains the HTML files:
 *     java LibraTrackServer.java
 * Then open: http://localhost:8080/login.html
 */
public class LibraTrackServer {

    private static final int PORT = Integer.parseInt(System.getenv().getOrDefault("PORT", "8080"));
private static final String COOKIE_FLAGS =
        "true".equalsIgnoreCase(System.getenv("COOKIE_SECURE")) ? "; Secure" : "";
    private static final Path WEB_ROOT = Path.of("").toAbsolutePath();
    private static final String HTML_TYPE = "text/html; charset=UTF-8";
    private static final int LOAN_DAYS = 14;

    // Pages that need a logged-in admin. Every POST except /login also needs one.
    private static final List<String> PROTECTED_PAGES = List.of(
            "/dashboard.html", "/books.html", "/book-form.html",
            "/students.html", "/borrow.html", "/reports.html", "/changepassword.html");

    // CSV data files, saved in the same folder as the HTML files.
    private static final Path USERS_FILE = WEB_ROOT.resolve("users.csv");
    private static final Path BOOKS_FILE = WEB_ROOT.resolve("books.csv");
    private static final Path STUDENTS_FILE = WEB_ROOT.resolve("students.csv");
    private static final Path LOANS_FILE = WEB_ROOT.resolve("loans.csv");
    private static final Path WAITLIST_FILE = WEB_ROOT.resolve("waitlist.csv");

    // Custom hash map for usernames (login check).
    private static final StringMap<String> users = new StringMap<>();

    // Active sessions: session token -> username. Kept in memory, so a restart logs everyone out.
    private static final StringMap<String> sessions = new StringMap<>();

    private static final SecureRandom random = new SecureRandom();

    // All library data.
    private static final Library library = new Library();

        public static void main(String[] args) throws IOException {
        loadAll();
        if (users.size() == 0) {
            // First run: create the admin account from the ADMIN_PASSWORD environment variable.
            // Only the hash is saved, never the password.
            String initialPassword = System.getenv("ADMIN_PASSWORD");
            if (initialPassword == null || initialPassword.length() < 6) {
                throw new IllegalStateException(
                        "Itakda ang ADMIN_PASSWORD (hindi bababa sa 6 characters) bago patakbuhin ang server.");
            }
            users.put("admin", hashPassword(initialPassword));
        }
        saveAll();

        HttpServer server = HttpServer.create(new InetSocketAddress(PORT), 0);
        server.createContext("/", LibraTrackServer::handleRequest);
        server.start();

        System.out.println("LibraTrack server running at http://localhost:" + PORT + "/login.html");
        System.out.println("Serving files from: " + WEB_ROOT);
    }

    // ---------- Request routing ----------

    private static void handleRequest(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getPath();
            boolean isGet = exchange.getRequestMethod().equalsIgnoreCase("GET");
            boolean isPost = exchange.getRequestMethod().equalsIgnoreCase("POST");

            if (isPost && path.equals("/login")) {
                handleLogin(exchange);
                return;
            }
            if (isGet && path.equals("/logout")) {
                handleLogout(exchange);
                return;
            }

            // Admin pages and all data changes need a logged-in admin.
            boolean needsLogin = isPost || PROTECTED_PAGES.contains(path);
            if (needsLogin && currentUser(exchange) == null) {
                redirect(exchange, "/login.html?error=2");
                return;
            }

            if (isPost) {
                handleDataChange(exchange, path);
                // The server handles one request at a time, so this save finishes
                // before the browser's next request is processed.
                saveAll();
            } else if (isGet && path.equals("/login.html")) {
                serveLogin(exchange);
            } else if (isGet && path.equals("/dashboard.html")) {
                serveDashboard(exchange);
            } else if (isGet && path.equals("/books.html")) {
                serveBooks(exchange);
            } else if (isGet && path.equals("/book-form.html")) {
                serveBookForm(exchange);
            } else if (isGet && path.equals("/students.html")) {
                serveStudents(exchange);
            } else if (isGet && path.equals("/borrow.html")) {
                serveBorrow(exchange);
            } else if (isGet && path.equals("/changepassword.html")) {
                serveChangePassword(exchange);
            } else if (isGet && path.equals("/reports.html")) {
                serveReports(exchange);
            } else if (isGet) {
                serveFile(exchange, path.equals("/") ? "login.html" : path.substring(1));
            } else {
                sendText(exchange, 405, "text/plain", "Method Not Allowed");
            }
        } catch (Exception e) {
            e.printStackTrace();
            sendText(exchange, 500, "text/plain", "Server error");
        }
    }

    private static void handleDataChange(HttpExchange exchange, String path) throws IOException {
        switch (path) {
            case "/books/add":      handleAddBook(exchange); break;
            case "/books/update":   handleUpdateBook(exchange); break;
            case "/books/delete":   handleDeleteBook(exchange); break;
            case "/students/add":   handleAddStudent(exchange); break;
            case "/borrow":         handleBorrow(exchange); break;
            case "/return":         handleReturn(exchange); break;
            case "/undo":           handleUndo(exchange); break;
            case "/password/change": handleChangePassword(exchange); break;
            case "/username/change": handleChangeUsername(exchange); break;
            default:                sendText(exchange, 404, "text/plain", "Not Found");
        }
    }

    // ---------- Login, sessions, logout ----------

    private static void handleLogin(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String username = form.getOrDefault("username", "");
        String password = form.getOrDefault("password", "");

        String storedHash = users.get(username);
        if (storedHash != null && storedHash.equals(hashPassword(password))) {
            System.out.println("Login success: " + username);

            // Create a random session token and send it to the browser as a cookie.
            String token = newToken();
            sessions.put(token, username);
            exchange.getResponseHeaders().add("Set-Cookie",
                    "session=" + token + "; Path=/; HttpOnly; SameSite=Strict HttpOnly; SameSite=Strict" + COOKIE_FLAGS);;
            redirect(exchange, "/dashboard.html");
        } else {
            System.out.println("Login failed: " + username);
            redirect(exchange, "/login.html?error=1");
        }
    }

    private static void handleLogout(HttpExchange exchange) throws IOException {
        String token = sessionToken(exchange);
        if (token != null) {
            sessions.remove(token);
        }
        // Max-Age=0 tells the browser to delete the cookie.
        exchange.getResponseHeaders().add("Set-Cookie",
                "session=; Path=/; Max-Age=0; HttpOnly; SameSite=StrictHttpOnly; SameSite=Strict" + COOKIE_FLAGS);;
        redirect(exchange, "/login.html");
    }

    // Returns the logged-in username, or null if the browser has no valid session.
    private static String currentUser(HttpExchange exchange) {
        String token = sessionToken(exchange);
        return token == null ? null : sessions.get(token);
    }

    // Reads the "session" value from the Cookie header.
    private static String sessionToken(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Cookie");
        if (header == null) {
            return null;
        }
        for (String part : header.split(";")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("session=")) {
                return trimmed.substring("session=".length());
            }
        }
        return null;
    }

    // A random 256-bit token. Guessing one is practically impossible.
    private static String newToken() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    private static void serveLogin(HttpExchange exchange) throws IOException {
        String code = parseForm(rawQuery(exchange)).getOrDefault("error", "");
        String message = "";
        if (code.equals("1")) {
            message = "Wrong username or password.";
        } else if (code.equals("2")) {
            message = "Please log in first.";
        }

        String html = readTemplate("login.html")
                .replace("{{MESSAGE}}", escapeHtml(message));

        sendText(exchange, 200, HTML_TYPE, html);
    }

    // ---------- Dashboard ----------

    private static void serveDashboard(HttpExchange exchange) throws IOException {
        List<Overdue> ranked = overdueRanking();

        String html = readTemplate("dashboard.html")
                .replace("{{TOTAL_BOOKS}}", String.valueOf(library.totalBooks))
                .replace("{{AVAILABLE_BOOKS}}", String.valueOf(library.availableBooks()))
                .replace("{{BORROWED_BOOKS}}", String.valueOf(library.borrowedBooks))
                .replace("{{OVERDUE_BOOKS}}", String.valueOf(ranked.size()))
                .replace("{{OVERDUE_ROWS}}", overdueRowsHtml(ranked))
                .replace("{{WAITLIST_ROWS}}", waitlistSummaryHtml());

        sendText(exchange, 200, HTML_TYPE, html);
    }

    private static String overdueRowsHtml(List<Overdue> ranked) {
        if (ranked.isEmpty()) {
            return "<tr><td colspan=\"5\">No overdue books.</td></tr>";
        }
        StringBuilder sb = new StringBuilder();
        int rank = 1;
        for (Overdue o : ranked) {
            Book b = library.booksByIsbn.get(o.loan.isbn);
            sb.append("<tr>")
              .append("<td>").append(rank++).append("</td>")
              .append("<td>").append(escapeHtml(o.loan.isbn)).append("</td>")
              .append("<td>").append(escapeHtml(b == null ? "" : b.title)).append("</td>")
              .append("<td>").append(escapeHtml(o.loan.studentId)).append("</td>")
              .append("<td>").append(o.days).append("</td>")
              .append("</tr>\n");
        }
        return sb.toString();
    }

    private static String waitlistSummaryHtml() {
        StringBuilder sb = new StringBuilder();
        for (Book b : library.titleTree.sortedByTitle()) {
            if (b.waitlist.size() > 0) {
                sb.append("<tr>")
                  .append("<td>").append(escapeHtml(b.isbn)).append("</td>")
                  .append("<td>").append(escapeHtml(b.title)).append("</td>")
                  .append("<td>").append(escapeHtml(String.join(", ", b.waitlist.asList()))).append("</td>")
                  .append("</tr>\n");
            }
        }
        return sb.length() == 0 ? "<tr><td colspan=\"3\">No one is waiting.</td></tr>" : sb.toString();
    }

    // Builds the overdue ranking with a max heap: insert every overdue loan, then take the largest first.
    private static List<Overdue> overdueRanking() {
        LocalDate today = LocalDate.now();
        OverdueHeap heap = new OverdueHeap();
        for (Loan loan : library.loans.values()) {
            long days = ChronoUnit.DAYS.between(loan.dueDate, today);
            if (days > 0) {
                heap.insert(new Overdue(loan, days));
            }
        }
        List<Overdue> ranked = new ArrayList<>();
        while (!heap.isEmpty()) {
            ranked.add(heap.extractMax());
        }
        return ranked;
    }

    // ---------- Find by ISBN with binary search ----------

    // Iterative binary search: halve the range until the ISBN is found or the range is empty.
    static Book binarySearchIsbn(List<Book> sortedByIsbn, String isbn) {
        int low = 0;
        int high = sortedByIsbn.size() - 1;
        while (low <= high) {
            int mid = (low + high) >>> 1;
            int c = sortedByIsbn.get(mid).isbn.compareTo(isbn);
            if (c == 0) {
                return sortedByIsbn.get(mid);
            }
            if (c < 0) {
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }
        return null;
    }

    private static String findResultHtml(String isbn) {
        String key = isbn.trim();
        if (key.isEmpty()) {
            return "";
        }
        // Binary search needs a sorted list, so sort by ISBN first (merge sort).
        List<Book> sorted = mergeSort(library.titleTree.sortedByTitle(),
                Comparator.comparing((Book b) -> b.isbn));
        Book found = binarySearchIsbn(sorted, key);
        if (found == null) {
            return "Not found: no book with ISBN " + escapeHtml(key) + ".";
        }
        return "Found: " + escapeHtml(found.title) + " by " + escapeHtml(found.author)
                + " (" + found.available() + " of " + found.copies + " available).";
    }

    // ---------- Reports ----------

    // GET /reports.html?sort=title|author|year
    private static void serveReports(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseForm(rawQuery(exchange));
        String sort = query.getOrDefault("sort", "title");

        String html = readTemplate("reports.html")
                .replace("{{OVERDUE_REPORT_ROWS}}", overdueReportHtml(overdueRanking()))
                .replace("{{CATALOG_ROWS}}", catalogReportHtml(sortBooks(library.titleTree.sortedByTitle(), sort)))
                .replace("{{FIND_RESULT}}", findResultHtml(query.getOrDefault("find", "")));

        sendText(exchange, 200, HTML_TYPE, html);
    }

    private static String overdueReportHtml(List<Overdue> ranked) {
        if (ranked.isEmpty()) {
            return "<tr><td colspan=\"6\">No overdue books.</td></tr>";
        }
        StringBuilder sb = new StringBuilder();
        int rank = 1;
        for (Overdue o : ranked) {
            Book b = library.booksByIsbn.get(o.loan.isbn);
            sb.append("<tr>")
              .append("<td>").append(rank++).append("</td>")
              .append("<td>").append(escapeHtml(o.loan.isbn)).append("</td>")
              .append("<td>").append(escapeHtml(b == null ? "" : b.title)).append("</td>")
              .append("<td>").append(escapeHtml(o.loan.studentId)).append("</td>")
              .append("<td>").append(o.loan.dueDate).append("</td>")
              .append("<td>").append(o.days).append("</td>")
              .append("</tr>\n");
        }
        return sb.toString();
    }

    private static String catalogReportHtml(List<Book> books) {
        if (books.isEmpty()) {
            return "<tr><td colspan=\"5\">No books in the catalog.</td></tr>";
        }
        StringBuilder sb = new StringBuilder();
        for (Book b : books) {
            sb.append("<tr>")
              .append("<td>").append(escapeHtml(b.isbn)).append("</td>")
              .append("<td>").append(escapeHtml(b.title)).append("</td>")
              .append("<td>").append(escapeHtml(b.author)).append("</td>")
              .append("<td>").append(b.year == 0 ? "" : String.valueOf(b.year)).append("</td>")
              .append("<td>").append(b.available()).append(" / ").append(b.copies).append("</td>")
              .append("</tr>\n");
        }
        return sb.toString();
    }

    // ---------- Books ----------

    // GET /books.html?q=...&sort=title|author|year
    private static void serveBooks(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseForm(rawQuery(exchange));
        String q = query.getOrDefault("q", "").trim();
        String sort = query.getOrDefault("sort", "title");
        String message = query.getOrDefault("message", "");

        String field = query.getOrDefault("field", "all");
        List<Book> results = sortBooks(searchBooks(q, field), sort);

        String html = readTemplate("books.html")
                .replace("{{MESSAGE}}", escapeHtml(message))
                .replace("{{QUERY}}", escapeHtml(q))
                .replace("{{FIELD}}", escapeHtml(field))
                .replace("{{SORT}}", escapeHtml(sort))
                .replace("{{BOOK_ROWS}}", bookRows(results));

        sendText(exchange, 200, HTML_TYPE, html);
    }

    // Search, limited to the field chosen in the dropdown.
    //   ISBN:   exact match through the hash map, O(1).
    //   Title:  exact match through the BST, O(log n), then partial match.
    //   Author: partial match.   Year: exact match.   All: any of these.
    private static List<Book> searchBooks(String q, String field) {
        List<Book> all = library.titleTree.sortedByTitle();
        if (q.isEmpty()) {
            return all;
        }
        boolean any = field.equals("all");

        if (any || field.equals("isbn")) {
            Book exact = library.booksByIsbn.get(q);
            if (exact != null) {
                List<Book> one = new ArrayList<>();
                one.add(exact);
                return one;
            }
        }
        if (field.equals("isbn")) {
            return new ArrayList<>();
        }

        if (any || field.equals("title")) {
            List<Book> byTitle = library.titleTree.findByTitle(q);
            if (!byTitle.isEmpty()) {
                return byTitle;
            }
        }

        String needle = q.toLowerCase();
        int year = parseInt(q, -1);
        List<Book> matches = new ArrayList<>();
        for (Book b : all) {
            boolean hit = ((any || field.equals("title")) && b.title.toLowerCase().contains(needle))
                       || ((any || field.equals("author")) && b.author.toLowerCase().contains(needle))
                       || ((any || field.equals("year")) && b.year == year);
            if (hit) {
                matches.add(b);
            }
        }
        return matches;
    }

    private static List<Book> sortBooks(List<Book> books, String sort) {
        Comparator<Book> cmp;
        switch (sort) {
            case "author":
                cmp = Comparator.comparing(b -> b.author.toLowerCase());
                break;
            case "year":
                cmp = Comparator.comparingInt(b -> b.year);
                break;
            default:
                cmp = Comparator.comparing(b -> b.title.toLowerCase());
        }
        return mergeSort(books, cmp);
    }

    // Merge sort: split the list in half, sort each half, then merge them.
    static List<Book> mergeSort(List<Book> items, Comparator<Book> cmp) {
        if (items.size() <= 1) {
            return items;
        }
        int mid = items.size() / 2;
        List<Book> left = mergeSort(items.subList(0, mid), cmp);
        List<Book> right = mergeSort(items.subList(mid, items.size()), cmp);

        List<Book> merged = new ArrayList<>(items.size());
        int i = 0;
        int j = 0;
        while (i < left.size() && j < right.size()) {
            if (cmp.compare(left.get(i), right.get(j)) <= 0) {
                merged.add(left.get(i++));
            } else {
                merged.add(right.get(j++));
            }
        }
        while (i < left.size()) merged.add(left.get(i++));
        while (j < right.size()) merged.add(right.get(j++));
        return merged;
    }

    private static String bookRows(List<Book> books) {
        if (books.isEmpty()) {
            return "<tr><td colspan=\"7\">No books found.</td></tr>";
        }
        StringBuilder sb = new StringBuilder();
        for (Book b : books) {
            String isbn = escapeHtml(b.isbn);
            sb.append("<tr>")
              .append("<td>").append(isbn).append("</td>")
              .append("<td>").append(escapeHtml(b.title)).append("</td>")
              .append("<td>").append(escapeHtml(b.author)).append("</td>")
              .append("<td>").append(b.year == 0 ? "" : String.valueOf(b.year)).append("</td>")
              .append("<td>").append(b.copies).append("</td>")
              .append("<td>").append(b.available()).append("</td>")
              .append("<td>")
              .append("<a href=\"/book-form.html?isbn=").append(urlEncode(b.isbn)).append("\">Edit</a> | ")
              .append("<form action=\"/books/delete\" method=\"post\" style=\"display:inline;\">")
              .append("<input type=\"hidden\" name=\"isbn\" value=\"").append(isbn).append("\">")
              .append("<button type=\"submit\">Delete</button>")
              .append("</form>")
              .append("</td>")
              .append("</tr>\n");
        }
        return sb.toString();
    }

    private static void handleAddBook(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String isbn = form.getOrDefault("isbn", "").trim();
        String title = form.getOrDefault("title", "").trim();
        String author = form.getOrDefault("author", "").trim();
        int year = parseInt(form.getOrDefault("year", ""), 0);
        int copies = parseInt(form.getOrDefault("copies", ""), -1);

        if (isbn.isEmpty() || title.isEmpty() || author.isEmpty()) {
            redirectTo(exchange, "books.html", "ISBN, title, and author are required.");
            return;
        }
        if (copies < 1) {
            redirectTo(exchange, "books.html", "Number of copies must be at least 1.");
            return;
        }
        if (library.isbns.contains(isbn)) {
            redirectTo(exchange, "books.html", "A book with this ISBN already exists.");
            return;
        }

        library.addBook(new Book(isbn, title, author, year, copies));
        library.undoStack.push(new Action(Action.Type.ADD, isbn, null, null, null));
        redirectTo(exchange, "books.html", "Book added.");
    }

    private static void serveBookForm(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseForm(rawQuery(exchange));
        String isbn = query.getOrDefault("isbn", "");
        String message = query.getOrDefault("message", "");

        Book book = library.booksByIsbn.get(isbn);
        if (book == null) {
            redirectTo(exchange, "books.html", "Book not found.");
            return;
        }

        String html = readTemplate("book-form.html")
                .replace("{{MESSAGE}}", escapeHtml(message))
                .replace("{{ISBN}}", escapeHtml(book.isbn))
                .replace("{{TITLE}}", escapeHtml(book.title))
                .replace("{{AUTHOR}}", escapeHtml(book.author))
                .replace("{{YEAR}}", book.year == 0 ? "" : String.valueOf(book.year))
                .replace("{{COPIES}}", String.valueOf(book.copies))
                .replace("{{BORROWED}}", String.valueOf(book.borrowed));

        sendText(exchange, 200, HTML_TYPE, html);
    }

    private static void handleUpdateBook(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String isbn = form.getOrDefault("isbn", "").trim();
        String title = form.getOrDefault("title", "").trim();
        String author = form.getOrDefault("author", "").trim();
        int year = parseInt(form.getOrDefault("year", ""), 0);
        int copies = parseInt(form.getOrDefault("copies", ""), -1);

        Book book = library.booksByIsbn.get(isbn);
        if (book == null) {
            redirectTo(exchange, "books.html", "Book not found.");
            return;
        }
        if (title.isEmpty() || author.isEmpty()) {
            redirectEdit(exchange, isbn, "Title and author are required.");
            return;
        }
        if (copies < book.borrowed) {
            redirectEdit(exchange, isbn, "Copies cannot be less than the number on loan (" + book.borrowed + ").");
            return;
        }

        library.updateBook(isbn, title, author, year, copies);
        List<String> lentTo = new ArrayList<>();
        while (book.available() > 0 && book.waitlist.size() > 0) {
            String next = book.waitlist.dequeue();
            library.lend(book, next, LocalDate.now().plusDays(LOAN_DAYS));
            lentTo.add(next);
        }
        String message = "Book updated.";
        if (!lentTo.isEmpty()) {
            message += " Lent to the next in line: " + String.join(", ", lentTo) + ".";
        }
        redirectTo(exchange, "books.html", message);
    }

    private static void handleDeleteBook(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String isbn = form.getOrDefault("isbn", "").trim();

        Book book = library.booksByIsbn.get(isbn);
        if (book == null) {
            redirectTo(exchange, "books.html", "Book not found.");
            return;
        }
        if (book.borrowed > 0) {
            redirectTo(exchange, "books.html", "This book is on loan and cannot be deleted.");
            return;
        }

        library.deleteBook(isbn);
        redirectTo(exchange, "books.html", "Book deleted.");
    }

    // ---------- Students and waitlist ----------

    private static void serveStudents(HttpExchange exchange) throws IOException {
        String message = parseForm(rawQuery(exchange)).getOrDefault("message", "");

        String html = readTemplate("students.html")
                .replace("{{MESSAGE}}", escapeHtml(message))
                .replace("{{WAITLIST_ROWS}}", waitlistDetailHtml());

        sendText(exchange, 200, HTML_TYPE, html);
    }

    private static String waitlistDetailHtml() {
        StringBuilder sb = new StringBuilder();
        for (Book b : library.titleTree.sortedByTitle()) {
            int position = 1;
            for (String studentId : b.waitlist.asList()) {
                Student s = library.students.get(studentId);
                sb.append("<tr>")
                  .append("<td>").append(escapeHtml(b.isbn)).append("</td>")
                  .append("<td>").append(escapeHtml(b.title)).append("</td>")
                  .append("<td>").append(position++).append("</td>")
                  .append("<td>").append(escapeHtml(studentId)).append("</td>")
                  .append("<td>").append(escapeHtml(s == null ? "" : s.name)).append("</td>")
                  .append("</tr>\n");
            }
        }
        return sb.length() == 0 ? "<tr><td colspan=\"5\">No one is on a waitlist.</td></tr>" : sb.toString();
    }

    private static void handleAddStudent(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String id = form.getOrDefault("studentId", "").trim();
        String name = form.getOrDefault("name", "").trim();

        if (id.isEmpty() || name.isEmpty()) {
            redirectTo(exchange, "students.html", "Student ID and name are required.");
            return;
        }
        if (library.students.containsKey(id)) {
            redirectTo(exchange, "students.html", "This student ID is already registered.");
            return;
        }

        library.students.put(id, new Student(id, name));
        redirectTo(exchange, "students.html", "Student registered.");
    }

    // ---------- Borrow, return, undo ----------

    private static void serveBorrow(HttpExchange exchange) throws IOException {
        String message = parseForm(rawQuery(exchange)).getOrDefault("message", "");

        String html = readTemplate("borrow.html")
                .replace("{{MESSAGE}}", escapeHtml(message))
                .replace("{{LOAN_ROWS}}", loanRowsHtml());

        sendText(exchange, 200, HTML_TYPE, html);
    }

    private static String loanRowsHtml() {
        if (library.loans.values().isEmpty()) {
            return "<tr><td colspan=\"7\">No books are on loan.</td></tr>";
        }
        LocalDate today = LocalDate.now();
        StringBuilder sb = new StringBuilder();
        for (Loan loan : library.loans.values()) {
            Book b = library.booksByIsbn.get(loan.isbn);
            long daysOverdue = Math.max(0, ChronoUnit.DAYS.between(loan.dueDate, today));
            sb.append("<tr>")
              .append("<td>").append(escapeHtml(loan.studentId)).append("</td>")
              .append("<td>").append(escapeHtml(loan.isbn)).append("</td>")
              .append("<td>").append(escapeHtml(b == null ? "" : b.title)).append("</td>")
              .append("<td>").append(loan.borrowDate).append("</td>")
              .append("<td>").append(loan.dueDate).append("</td>")
              .append("<td>").append(daysOverdue).append("</td>")
              .append("<td>")
              .append("<form action=\"/return\" method=\"post\" style=\"display:inline;\">")
              .append("<input type=\"hidden\" name=\"studentId\" value=\"").append(escapeHtml(loan.studentId)).append("\">")
              .append("<input type=\"hidden\" name=\"isbn\" value=\"").append(escapeHtml(loan.isbn)).append("\">")
              .append("<button type=\"submit\">Return</button>")
              .append("</form>")
              .append("</td>")
              .append("</tr>\n");
        }
        return sb.toString();
    }

    private static void handleBorrow(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String studentId = form.getOrDefault("studentId", "").trim();
        String isbn = form.getOrDefault("isbn", "").trim();
        LocalDate due = parseDate(form.getOrDefault("dueDate", ""), LocalDate.now().plusDays(LOAN_DAYS));

        if (!library.students.containsKey(studentId)) {
            redirectTo(exchange, "borrow.html", "Student not registered. Register them on the Students page first.");
            return;
        }
        Book book = library.booksByIsbn.get(isbn);
        if (book == null) {
            redirectTo(exchange, "borrow.html", "Book not found.");
            return;
        }
        // Duplicate borrower check: one loan per student per book.
        if (library.loanKeys.contains(isbn + "|" + studentId)) {
            redirectTo(exchange, "borrow.html", "This student already has this book on loan.");
            return;
        }
        if (book.waitlist.contains(studentId)) {
            redirectTo(exchange, "borrow.html", "This student is already on the waitlist for this book.");
            return;
        }

        if (book.available() > 0 && book.waitlist.size() == 0) {
            Loan loan = library.lend(book, studentId, due);
            library.undoStack.push(new Action(Action.Type.BORROW, isbn, studentId, loan, null));
            redirectTo(exchange, "borrow.html", "Book lent to " + studentId + ". Due on " + loan.dueDate + ".");
        } else {
            book.waitlist.enqueue(studentId);
            library.undoStack.push(new Action(Action.Type.JOIN_WAITLIST, isbn, studentId, null, null));
            redirectTo(exchange, "borrow.html",
                    "No copy is free. Student added to the waitlist at position " + book.waitlist.size() + ".");
        }
    }

    private static void handleReturn(HttpExchange exchange) throws IOException {
        Map<String, String> form = parseForm(readBody(exchange));
        String studentId = form.getOrDefault("studentId", "").trim();
        String isbn = form.getOrDefault("isbn", "").trim();

        Loan loan = library.loans.get(isbn + "|" + studentId);
        if (loan == null) {
            redirectTo(exchange, "borrow.html", "This student does not have this book on loan.");
            return;
        }
        Book book = library.booksByIsbn.get(isbn);

        library.unlend(loan);

        // The copy goes to the next student in the queue, if there is one (FIFO).
        Loan autoLoan = null;
        String next = book.waitlist.dequeue();
        if (next != null) {
            autoLoan = library.lend(book, next, LocalDate.now().plusDays(LOAN_DAYS));
        }

        library.undoStack.push(new Action(Action.Type.RETURN, isbn, studentId, loan, autoLoan));

        if (next != null) {
            redirectTo(exchange, "borrow.html", "Book returned. Lent to the next student on the waitlist: " + next + ".");
        } else {
            redirectTo(exchange, "borrow.html", "Book returned.");
        }
    }

    // Reverses the most recent add, borrow, return, or waitlist join.
    private static void handleUndo(HttpExchange exchange) throws IOException {
        Action action = library.undoStack.pop();
        if (action == null) {
            redirectTo(exchange, "borrow.html", "Nothing to undo.");
            return;
        }

        String message;
        if (action.type == Action.Type.ADD) {
            Book book = library.booksByIsbn.get(action.isbn);
            if (book == null) {
                message = "Nothing to undo: the book was already deleted.";
            } else if (book.borrowed > 0) {
                library.undoStack.push(action);   // put it back, the action could not be undone
                message = "Cannot undo: copies of this book are on loan.";
            } else {
                library.deleteBook(action.isbn);
                message = "Undid: the added book was removed.";
            }
        } else if (action.type == Action.Type.BORROW) {
            library.unlend(action.loan);
            message = "Undid: the loan was removed.";
        } else if (action.type == Action.Type.RETURN) {
            // Take back the automatic loan, put that student back at the front of the queue,
            // then restore the original loan.
            if (action.autoLoan != null) {
                library.unlend(action.autoLoan);
                library.booksByIsbn.get(action.isbn).waitlist.pushFront(action.autoLoan.studentId);
            }
            library.restore(action.loan);
            message = "Undid: the return was reversed.";
        } else {
            // JOIN_WAITLIST: the student is the last one in the queue at this point.
            library.booksByIsbn.get(action.isbn).waitlist.removeLast();
            message = "Undid: the waitlist entry was removed.";
        }

        redirectTo(exchange, "borrow.html", message);
    }

    // ---------- CSV: save and load ----------

    // Loads all data at startup. Loans and the waitlist are loaded after the books they refer to.
    private static void loadAll() throws IOException {
        for (String[] row : readCsv(USERS_FILE)) {
            if (row.length >= 2) users.put(row[0], row[1]);
        }
        for (String[] row : readCsv(BOOKS_FILE)) {
            if (row.length >= 5) {
                library.addBook(new Book(row[0], row[1], row[2], parseInt(row[3], 0), parseInt(row[4], 1)));
            }
        }
        for (String[] row : readCsv(STUDENTS_FILE)) {
            if (row.length >= 2) library.students.put(row[0], new Student(row[0], row[1]));
        }
        for (String[] row : readCsv(LOANS_FILE)) {
            if (row.length >= 4 && library.booksByIsbn.containsKey(row[0])) {
                library.restore(new Loan(row[0], row[1], LocalDate.parse(row[2]), LocalDate.parse(row[3])));
            }
        }
        for (String[] row : readCsv(WAITLIST_FILE)) {
            if (row.length >= 2 && library.booksByIsbn.containsKey(row[0])) {
                library.booksByIsbn.get(row[0]).waitlist.enqueue(row[1]);
            }
        }
    }

    // Writes all data to the CSV files. Called after every change.
    private static void saveAll() throws IOException {
        List<String> userLines = new ArrayList<>();
        userLines.add("username,passwordHash");
        for (String username : users.keys()) {
            userLines.add(csvLine(username, users.get(username)));
        }
        Files.write(USERS_FILE, userLines, StandardCharsets.UTF_8);

        List<String> bookLines = new ArrayList<>();
        bookLines.add("isbn,title,author,year,copies");
        for (Book b : library.titleTree.sortedByTitle()) {
            bookLines.add(csvLine(b.isbn, b.title, b.author, String.valueOf(b.year), String.valueOf(b.copies)));
        }
        Files.write(BOOKS_FILE, bookLines, StandardCharsets.UTF_8);

        List<String> studentLines = new ArrayList<>();
        studentLines.add("studentId,name");
        for (Student s : library.students.values()) {
            studentLines.add(csvLine(s.id, s.name));
        }
        Files.write(STUDENTS_FILE, studentLines, StandardCharsets.UTF_8);

        List<String> loanLines = new ArrayList<>();
        loanLines.add("isbn,studentId,borrowDate,dueDate");
        for (Loan loan : library.loans.values()) {
            loanLines.add(csvLine(loan.isbn, loan.studentId, loan.borrowDate.toString(), loan.dueDate.toString()));
        }
        Files.write(LOANS_FILE, loanLines, StandardCharsets.UTF_8);

        List<String> waitLines = new ArrayList<>();
        waitLines.add("isbn,studentId");
        for (Book b : library.titleTree.sortedByTitle()) {
            for (String studentId : b.waitlist.asList()) {
                waitLines.add(csvLine(b.isbn, studentId));
            }
        }
        Files.write(WAITLIST_FILE, waitLines, StandardCharsets.UTF_8);
    }

    // Reads a CSV file and returns the rows after the header line.
    private static List<String[]> readCsv(Path file) throws IOException {
        List<String[]> rows = new ArrayList<>();
        if (!Files.exists(file)) {
            return rows;
        }
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        for (int i = 1; i < lines.size(); i++) {
            if (!lines.get(i).isBlank()) {
                rows.add(parseCsvLine(lines.get(i)));
            }
        }
        return rows;
    }

    // Splits one CSV line. Handles quoted fields, such as "Smith, John".
    private static String[] parseCsvLine(String line) {
        List<String> fields = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
                        current.append('"');
                        i++;
                    } else {
                        inQuotes = false;
                    }
                } else {
                    current.append(c);
                }
            } else if (c == '"') {
                inQuotes = true;
            } else if (c == ',') {
                fields.add(current.toString());
                current.setLength(0);
            } else {
                current.append(c);
            }
        }
        fields.add(current.toString());
        return fields.toArray(new String[0]);
    }

    private static String csvLine(String... fields) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < fields.length; i++) {
            if (i > 0) sb.append(',');
            sb.append(csvEscape(fields[i]));
        }
        return sb.toString();
    }

    // Puts a field in quotes if it has a comma, a quote, or a line break.
    private static String csvEscape(String s) {
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    // ---------- Change password ----------

    private static void serveChangePassword(HttpExchange exchange) throws IOException {
        String message = parseForm(rawQuery(exchange)).getOrDefault("message", "");
        String html = readTemplate("changepassword.html")
                .replace("{{MESSAGE}}", escapeHtml(message));
        sendText(exchange, 200, HTML_TYPE, html);
    }

    // POST /password/change: the logged-in admin changes their own password.
    private static void handleChangePassword(HttpExchange exchange) throws IOException {
        String username = currentUser(exchange);
        Map<String, String> form = parseForm(readBody(exchange));
        String current = form.getOrDefault("currentPassword", "");
        String newPassword = form.getOrDefault("newPassword", "");
        String confirm = form.getOrDefault("confirmPassword", "");

        // Check the current password against the stored hash.
        String storedHash = users.get(username);
        if (storedHash == null || !storedHash.equals(hashPassword(current))) {
            redirectTo(exchange, "changepassword.html", "Current password is wrong.");
            return;
        }
        if (newPassword.length() < 6) {
            redirectTo(exchange, "changepassword.html", "New password must be at least 6 characters.");
            return;
        }
        if (!newPassword.equals(confirm)) {
            redirectTo(exchange, "changepassword.html", "New password and confirmation do not match.");
            return;
        }
        if (newPassword.equals(current)) {
            redirectTo(exchange, "changepassword.html", "New password must be different from the current one.");
            return;
        }

        // Only the hash is stored, never the new password itself.
        users.put(username, hashPassword(newPassword));
        System.out.println("Password changed: " + username);
        redirectTo(exchange, "changepassword.html", "Password changed.");
    }

    // POST /username/change: the logged-in admin changes their username. The password is required.
    private static void handleChangeUsername(HttpExchange exchange) throws IOException {
        String oldName = currentUser(exchange);
        String token = sessionToken(exchange);
        Map<String, String> form = parseForm(readBody(exchange));
        String password = form.getOrDefault("currentPassword", "");
        String newName = form.getOrDefault("newUsername", "").trim();

        String storedHash = users.get(oldName);
        if (storedHash == null || !storedHash.equals(hashPassword(password))) {
            redirectTo(exchange, "changepassword.html", "Current password is wrong.");
            return;
        }
        if (!newName.matches("[A-Za-z0-9_.]{3,30}")) {
            redirectTo(exchange, "changepassword.html",
                    "Username must be 3 to 30 letters, numbers, underscores, or dots.");
            return;
        }
        if (newName.equals(oldName)) {
            redirectTo(exchange, "changepassword.html", "That is already your username.");
            return;
        }
        if (users.containsKey(newName)) {
            redirectTo(exchange, "changepassword.html", "This username is already taken.");
            return;
        }

        // Move the same password hash to the new name, then point the session to the new name.
        users.remove(oldName);
        users.put(newName, storedHash);
        sessions.put(token, newName);
        System.out.println("Username changed: " + oldName + " -> " + newName);
        redirectTo(exchange, "changepassword.html", "Username changed to " + newName + ".");
    }

    // ---------- Serving other HTML files ----------

    private static void serveFile(HttpExchange exchange, String fileName) throws IOException {
        Path file = WEB_ROOT.resolve(fileName).normalize();

        // Block requests that try to leave the folder, like "../secret.txt".
        // Do not serve the CSV files directly, they hold the password hashes.
        if (!file.startsWith(WEB_ROOT) || !Files.isRegularFile(file) || fileName.endsWith(".csv")) {
            sendText(exchange, 404, "text/plain", "Not Found");
            return;
        }

        byte[] bytes = Files.readAllBytes(file);
        exchange.getResponseHeaders().set("Content-Type", contentType(fileName));
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String contentType(String fileName) {
        if (fileName.endsWith(".html")) return HTML_TYPE;
        if (fileName.endsWith(".css")) return "text/css; charset=UTF-8";
        if (fileName.endsWith(".js")) return "application/javascript; charset=UTF-8";
        return "application/octet-stream";
    }

    // ---------- Helpers ----------

    private static String readTemplate(String fileName) throws IOException {
        return Files.readString(WEB_ROOT.resolve(fileName), StandardCharsets.UTF_8);
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        return new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static String rawQuery(HttpExchange exchange) {
        String query = exchange.getRequestURI().getRawQuery();
        return query == null ? "" : query;
    }

    // Turns "username=admin&password=admin123" into a map.
    private static Map<String, String> parseForm(String body) {
        Map<String, String> result = new HashMap<>();
        if (body.isEmpty()) {
            return result;
        }
        for (String pair : body.split("&")) {
            String[] parts = pair.split("=", 2);
            String key = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
            String value = parts.length > 1 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "";
            result.put(key, value);
        }
        return result;
    }

    private static int parseInt(String text, int fallback) {
        try {
            return Integer.parseInt(text.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static LocalDate parseDate(String text, LocalDate fallback) {
        try {
            return LocalDate.parse(text.trim());
        } catch (DateTimeParseException e) {
            return fallback;
        }
    }

    // Passwords are stored as SHA-256 hashes, never as plain text.
    private static String hashPassword(String password) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static String escapeHtml(String s) {
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private static void sendText(HttpExchange exchange, int status, String type, String text) throws IOException {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", type);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void redirect(HttpExchange exchange, String location) throws IOException {
        exchange.getResponseHeaders().set("Location", location);
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    private static void redirectTo(HttpExchange exchange, String page, String message) throws IOException {
        redirect(exchange, "/" + page + "?message=" + urlEncode(message));
    }

    private static void redirectEdit(HttpExchange exchange, String isbn, String message) throws IOException {
        redirect(exchange, "/book-form.html?isbn=" + urlEncode(isbn) + "&message=" + urlEncode(message));
    }

    // ---------- Data model ----------

    static class Book {
        final String isbn;
        String title;
        String author;
        int year;      // 0 means unknown
        int copies;
        int borrowed = 0;
        final WaitQueue waitlist = new WaitQueue();

        Book(String isbn, String title, String author, int year, int copies) {
            this.isbn = isbn;
            this.title = title;
            this.author = author;
            this.year = year;
            this.copies = copies;
        }

        int available() {
            return copies - borrowed;
        }
    }

    static class Student {
        final String id;
        final String name;

        Student(String id, String name) {
            this.id = id;
            this.name = name;
        }
    }

    static class Loan {
        final String isbn;
        final String studentId;
        final LocalDate borrowDate;
        final LocalDate dueDate;

        Loan(String isbn, String studentId, LocalDate borrowDate, LocalDate dueDate) {
            this.isbn = isbn;
            this.studentId = studentId;
            this.borrowDate = borrowDate;
            this.dueDate = dueDate;
        }

        // One loan per student per book.
        String key() {
            return isbn + "|" + studentId;
        }
    }

    static class Overdue {
        final Loan loan;
        final long days;

        Overdue(Loan loan, long days) {
            this.loan = loan;
            this.days = days;
        }
    }

    // One record of an action, so it can be undone.
    static class Action {
        enum Type { ADD, BORROW, RETURN, JOIN_WAITLIST }

        final Type type;
        final String isbn;
        final String studentId;
        final Loan loan;       // for BORROW and RETURN
        final Loan autoLoan;   // for RETURN: the loan given to the next student in the queue, if any

        Action(Type type, String isbn, String studentId, Loan loan, Loan autoLoan) {
            this.type = type;
            this.isbn = isbn;
            this.studentId = studentId;
            this.loan = loan;
            this.autoLoan = autoLoan;
        }
    }

    // Holds all the data and keeps the counters correct.
    static class Library {
        final StringMap<Book> booksByIsbn = new StringMap<>();   // O(1) lookup by ISBN
        final BookTree titleTree = new BookTree();                // sorted by title
        final StringMap<Student> students = new StringMap<>();
        final StringMap<Loan> loans = new StringMap<>();          // current loans, one per key
        final ActionStack undoStack = new ActionStack();
        final StringSet isbns = new StringSet();      // no duplicate ISBNs
        final StringSet loanKeys = new StringSet();   // isbn|studentId for each current loan

        int totalBooks = 0;      // total copies in the library
        int borrowedBooks = 0;   // copies currently on loan

        int availableBooks() {
            return totalBooks - borrowedBooks;
        }

        void addBook(Book book) {
            booksByIsbn.put(book.isbn, book);
            isbns.add(book.isbn);
            titleTree.insert(book);
            totalBooks += book.copies;
            borrowedBooks += book.borrowed;
        }

        void updateBook(String isbn, String title, String author, int year, int copies) {
            Book book = booksByIsbn.get(isbn);
            // Remove before changing the title, because the title decides the BST position.
            titleTree.delete(book);
            totalBooks += copies - book.copies;
            book.title = title;
            book.author = author;
            book.year = year;
            book.copies = copies;
            titleTree.insert(book);
        }

        void deleteBook(String isbn) {
            Book book = booksByIsbn.remove(isbn);
            isbns.remove(isbn);
            titleTree.delete(book);
            totalBooks -= book.copies;
            borrowedBooks -= book.borrowed;
        }

        Loan lend(Book book, String studentId, LocalDate due) {
            Loan loan = new Loan(book.isbn, studentId, LocalDate.now(), due);
            restore(loan);
            return loan;
        }

        // Puts a loan back into the records. Used by lend(), undo, and loading from CSV.
        void restore(Loan loan) {
            Book book = booksByIsbn.get(loan.isbn);
            loans.put(loan.key(), loan);
            loanKeys.add(loan.key());
            book.borrowed++;
            borrowedBooks++;
        }

        void unlend(Loan loan) {
            Book book = booksByIsbn.get(loan.isbn);
            loans.remove(loan.key());
            loanKeys.remove(loan.key());
            book.borrowed--;
            borrowedBooks--;
        }
    }

    // ---------- Custom data structure: binary search tree ordered by title ----------

    static class BookTree {

        private static class Node {
            Book book;
            Node left;
            Node right;

            Node(Book book) {
                this.book = book;
            }
        }

        private Node root;

        // Order by title, then ISBN, so every book has a unique position.
        private static int compare(Book a, Book b) {
            int byTitle = a.title.compareToIgnoreCase(b.title);
            return byTitle != 0 ? byTitle : a.isbn.compareTo(b.isbn);
        }

        void insert(Book book) {
            root = insert(root, book);
        }

        private Node insert(Node node, Book book) {
            if (node == null) {
                return new Node(book);
            }
            if (compare(book, node.book) < 0) {
                node.left = insert(node.left, book);
            } else {
                node.right = insert(node.right, book);
            }
            return node;
        }

        void delete(Book book) {
            root = delete(root, book);
        }

        private Node delete(Node node, Book target) {
            if (node == null) {
                return null;
            }
            int c = compare(target, node.book);
            if (c < 0) {
                node.left = delete(node.left, target);
            } else if (c > 0) {
                node.right = delete(node.right, target);
            } else {
                if (node.left == null) return node.right;
                if (node.right == null) return node.left;
                // Two children: copy the smallest book from the right side, then remove that one.
                Node min = node.right;
                while (min.left != null) {
                    min = min.left;
                }
                node.book = min.book;
                node.right = delete(node.right, min.book);
            }
            return node;
        }

        // BST search by title. Books with the same title are next to each other in the tree,
        // so the search follows one side at a time instead of checking every book.
        List<Book> findByTitle(String title) {
            List<Book> out = new ArrayList<>();
            collectByTitle(root, title, out);
            return out;
        }

        private void collectByTitle(Node node, String title, List<Book> out) {
            if (node == null) {
                return;
            }
            int c = node.book.title.compareToIgnoreCase(title);
            if (c > 0) {
                collectByTitle(node.left, title, out);
            } else if (c < 0) {
                collectByTitle(node.right, title, out);
            } else {
                collectByTitle(node.left, title, out);
                out.add(node.book);
                collectByTitle(node.right, title, out);
            }
        }

        // Height: the longest path from the root down to a leaf.
        int height() {
            return height(root);
        }

        private int height(Node node) {
            return node == null ? 0 : 1 + Math.max(height(node.left), height(node.right));
        }

        // In-order traversal gives the books in title order.
        List<Book> sortedByTitle() {
            List<Book> out = new ArrayList<>();
            inOrder(root, out);
            return out;
        }

        private void inOrder(Node node, List<Book> out) {
            if (node == null) {
                return;
            }
            inOrder(node.left, out);
            out.add(node.book);
            inOrder(node.right, out);
        }
    }

    // ---------- Custom data structure: queue (linked list) for each book's waitlist ----------

    static class WaitQueue {

        private static class Node {
            final String studentId;
            Node next;

            Node(String studentId) {
                this.studentId = studentId;
            }
        }

        private Node head;
        private Node tail;
        private int size = 0;

        void enqueue(String studentId) {          // join at the back
            Node node = new Node(studentId);
            if (tail == null) {
                head = tail = node;
            } else {
                tail.next = node;
                tail = node;
            }
            size++;
        }

        String dequeue() {                        // leave from the front
            if (head == null) {
                return null;
            }
            String id = head.studentId;
            head = head.next;
            if (head == null) {
                tail = null;
            }
            size--;
            return id;
        }

        void pushFront(String studentId) {        // used by undo: back to the front of the line
            Node node = new Node(studentId);
            node.next = head;
            head = node;
            if (tail == null) {
                tail = node;
            }
            size++;
        }

        String removeLast() {                     // used by undo of a join
            if (head == null) {
                return null;
            }
            if (head == tail) {
                String id = head.studentId;
                head = tail = null;
                size--;
                return id;
            }
            Node prev = head;
            while (prev.next != tail) {
                prev = prev.next;
            }
            String id = tail.studentId;
            prev.next = null;
            tail = prev;
            size--;
            return id;
        }

        boolean contains(String studentId) {
            for (Node n = head; n != null; n = n.next) {
                if (n.studentId.equals(studentId)) {
                    return true;
                }
            }
            return false;
        }

        List<String> asList() {
            List<String> out = new ArrayList<>();
            for (Node n = head; n != null; n = n.next) {
                out.add(n.studentId);
            }
            return out;
        }

        int size() {
            return size;
        }
    }

    // ---------- Custom data structure: stack (linked list) for undo ----------

    static class ActionStack {

        private static class Node {
            final Action action;
            final Node next;

            Node(Action action, Node next) {
                this.action = action;
                this.next = next;
            }
        }

        private Node top;

        void push(Action action) {
            top = new Node(action, top);
        }

        Action pop() {
            if (top == null) {
                return null;
            }
            Action action = top.action;
            top = top.next;
            return action;
        }
    }

    // ---------- Custom data structure: max heap for the overdue ranking ----------

    static class OverdueHeap {
        private final List<Overdue> items = new ArrayList<>();

        boolean isEmpty() {
            return items.isEmpty();
        }

        void insert(Overdue item) {
            items.add(item);
            siftUp(items.size() - 1);
        }

        Overdue extractMax() {
            if (items.isEmpty()) {
                return null;
            }
            Overdue top = items.get(0);
            Overdue last = items.remove(items.size() - 1);
            if (!items.isEmpty()) {
                items.set(0, last);
                siftDown(0);
            }
            return top;
        }

        private void siftUp(int i) {
            while (i > 0) {
                int parent = (i - 1) / 2;
                if (items.get(i).days <= items.get(parent).days) {
                    break;
                }
                swap(i, parent);
                i = parent;
            }
        }

        private void siftDown(int i) {
            while (true) {
                int left = 2 * i + 1;
                int right = left + 1;
                int largest = i;
                if (left < items.size() && items.get(left).days > items.get(largest).days) {
                    largest = left;
                }
                if (right < items.size() && items.get(right).days > items.get(largest).days) {
                    largest = right;
                }
                if (largest == i) {
                    break;
                }
                swap(i, largest);
                i = largest;
            }
        }

        private void swap(int a, int b) {
            Overdue temp = items.get(a);
            items.set(a, items.get(b));
            items.set(b, temp);
        }
    }

    // ---------- Custom data structure: set, so nothing is stored twice ----------

    static class StringSet {

        private static class Node {
            final String item;
            Node next;

            Node(String item, Node next) {
                this.item = item;
                this.next = next;
            }
        }

        private Node[] buckets = new Node[64];
        private int size = 0;

        // Doubles the number of buckets and moves every item to its new bucket.
        private void resize() {
            Node[] old = buckets;
            buckets = new Node[old.length * 2];
            for (Node bucket : old) {
                for (Node n = bucket; n != null; n = n.next) {
                    int index = indexFor(n.item);
                    buckets[index] = new Node(n.item, buckets[index]);
                }
            }
        }

        private int indexFor(String item) {
            int h = 0;
            for (int i = 0; i < item.length(); i++) {
                h = 31 * h + item.charAt(i);
            }
            return Math.floorMod(h, buckets.length);
        }

        // Returns false if the item was already in the set.
        boolean add(String item) {
            if (contains(item)) {
                return false;
            }
            int index = indexFor(item);
            buckets[index] = new Node(item, buckets[index]);
            size++;
            // Grow when the table is 75% full, so chains stay short.
            if (size > buckets.length * 3 / 4) {
                resize();
            }
            return true;
        }

        boolean contains(String item) {
            for (Node n = buckets[indexFor(item)]; n != null; n = n.next) {
                if (n.item.equals(item)) {
                    return true;
                }
            }
            return false;
        }

        boolean remove(String item) {
            int index = indexFor(item);
            Node prev = null;
            for (Node n = buckets[index]; n != null; prev = n, n = n.next) {
                if (n.item.equals(item)) {
                    if (prev == null) {
                        buckets[index] = n.next;
                    } else {
                        prev.next = n.next;
                    }
                    size--;
                    return true;
                }
            }
            return false;
        }

        int size() {
            return size;
        }
    }

    // ---------- Custom data structure: hash map with string keys and chaining ----------

    static class StringMap<V> {

        private static class Entry<T> {
            final String key;
            T value;
            Entry<T> next;

            Entry(String key, T value, Entry<T> next) {
                this.key = key;
                this.value = value;
                this.next = next;
            }
        }

        private Entry<V>[] buckets;
        private int size = 0;

        @SuppressWarnings("unchecked")
        StringMap() {
            buckets = (Entry<V>[]) new Entry[16];
        }

        // Doubles the number of buckets and moves every entry to its new bucket.
        @SuppressWarnings("unchecked")
        private void resize() {
            Entry<V>[] old = buckets;
            buckets = (Entry<V>[]) new Entry[old.length * 2];
            for (Entry<V> bucket : old) {
                for (Entry<V> e = bucket; e != null; e = e.next) {
                    int index = indexFor(e.key);
                    buckets[index] = new Entry<>(e.key, e.value, buckets[index]);
                }
            }
        }

        // Polynomial string hash: h = 31 * h + character
        private int indexFor(String key) {
            int h = 0;
            for (int i = 0; i < key.length(); i++) {
                h = 31 * h + key.charAt(i);
            }
            return Math.floorMod(h, buckets.length);
        }

        void put(String key, V value) {
            int index = indexFor(key);
            for (Entry<V> e = buckets[index]; e != null; e = e.next) {
                if (e.key.equals(key)) {
                    e.value = value;
                    return;
                }
            }
            buckets[index] = new Entry<>(key, value, buckets[index]);
            size++;
            // Grow when the table is 75% full, so chains stay short and lookups stay O(1) on average.
            if (size > buckets.length * 3 / 4) {
                resize();
            }
        }

        V get(String key) {
            int index = indexFor(key);
            for (Entry<V> e = buckets[index]; e != null; e = e.next) {
                if (e.key.equals(key)) {
                    return e.value;
                }
            }
            return null;
        }

        boolean containsKey(String key) {
            return get(key) != null;
        }

        V remove(String key) {
            int index = indexFor(key);
            Entry<V> prev = null;
            for (Entry<V> e = buckets[index]; e != null; prev = e, e = e.next) {
                if (e.key.equals(key)) {
                    if (prev == null) {
                        buckets[index] = e.next;
                    } else {
                        prev.next = e.next;
                    }
                    size--;
                    return e.value;
                }
            }
            return null;
        }

        List<V> values() {
            List<V> out = new ArrayList<>();
            for (Entry<V> bucket : buckets) {
                for (Entry<V> e = bucket; e != null; e = e.next) {
                    out.add(e.value);
                }
            }
            return out;
        }

        List<String> keys() {
            List<String> out = new ArrayList<>();
            for (Entry<V> bucket : buckets) {
                for (Entry<V> e = bucket; e != null; e = e.next) {
                    out.add(e.key);
                }
            }
            return out;
        }

        int size() {
            return size;
        }
    }
}
