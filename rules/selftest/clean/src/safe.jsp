<%-- <%= request.getParameter("name") %>  주석 처리된 옛 코드 --%>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<c:out value="${param.name}"/>
<script>
  // document.getElementById("x").innerHTML = data;
  document.getElementById("x").textContent = data;
</script>
