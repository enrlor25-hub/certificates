package server;
//
import static java.net.HttpURLConnection.HTTP_BAD_REQUEST;
import static java.net.HttpURLConnection.HTTP_NO_CONTENT;
import static java.net.HttpURLConnection.HTTP_NOT_FOUND;
import static java.net.HttpURLConnection.HTTP_OK;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.cert.Certificate;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.util.logging.Level;
import java.util.logging.Logger;
import javax.xml.crypto.MarshalException;
import javax.xml.crypto.dsig.XMLSignature;
import javax.xml.crypto.dsig.XMLSignatureException;
import javax.xml.crypto.dsig.XMLSignatureFactory;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.dom.DOMSource;
import javax.xml.validation.Schema;
import javax.xml.validation.Validator;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.xml.sax.SAXException;
import xsigparser.XsignatureParser;
//
final class UPNAValideHandler implements HttpHandler {
  
  static private final String CLASS_NAME = UPNAValideHandler.class.getName();
  static private final Logger LOGGER = Logger.getLogger(CLASS_NAME);
  
  static private final int NO_CONTENT = -1;

  // Atributos de objeto:
  // - Índice en RAM del contenido del truststore con claves públicas de docentes
  // - Parser para procesar documentos de firma XML
  // - Esquema para validación de estructura de documentos de firma XML
  private final KeyStore truststore;
  private final DocumentBuilder parser;
  private final Schema schema;
  
  UPNAValideHandler (final DocumentBuilderFactory parserFactory,
                           final Schema schema,
                           final KeyStore truststore) throws ParserConfigurationException {
    try {
      this.truststore = truststore;
      // Si la factoría no está preparada para operar con varias
      // hebras de trabajo, habría que emplear un bloque synchronize().
      this.parser = parserFactory.newDocumentBuilder();
      this.schema = schema;
    } catch (final ParserConfigurationException ex) {
      LOGGER.warning("problema en configuración del parser");
      LOGGER.log(Level.SEVERE, "", ex);
      throw ex;
    }
  } 

  @Override
  public void handle (final HttpExchange httpExchange) throws IOException {

    final String requestMethodName = httpExchange.getRequestMethod();    
    if ("PUT".compareTo(requestMethodName) == 0) {
      handlePutRequest(httpExchange);
    } else {
      httpExchange.sendResponseHeaders(HTTP_BAD_REQUEST, NO_CONTENT);
    }
    
  } 
  
  private void handlePutRequest (final HttpExchange httpExchange) throws IOException {
    
    try (OutputStream body = httpExchange.getResponseBody();
         DataOutputStream os = new DataOutputStream(body)) {
        
      LOGGER.info("recepción de documento XML de firma");

      // 1: recibir el contenido del fichero de firma e instanciar objeto Document
      final Document documento;
      try(InputStream in=httpExchange.getRequestBody()){
          synchronized(parser){
              parser.reset();
              documento=parser.parse(in);
          }
      } catch(final SAXException ex){
          LOGGER.log(Level.WARNING,"documento corrotto",ex);
          httpExchange.sendResponseHeaders(HTTP_NO_CONTENT, NO_CONTENT);
          return;
      } catch(final IOException ex){
          LOGGER.log(Level.WARNING,"problemi in lettura",ex);
          httpExchange.sendResponseHeaders(HTTP_NO_CONTENT, NO_CONTENT);
          return;
      }


      // 2: verificar la estructura del documento XML; si el resultado
      //    es negativo, se devuelve respuesta negativa y el proceso finaliza.
      if(!validateXMLDocument(documento)) {
          LOGGER.warning("il documento ricevuto non soddisfa lo schema");
          httpExchange.sendResponseHeaders(HTTP_OK, 1);
          os.writeBoolean(false);
          return;
      }
      
      LOGGER.info("validada estructura de documento XML de firma recibido");
          
      // 3: verificar la firma contenida en els documento XML y devolver respuesta.
      final boolean verificationResult;
      try{
          verificationResult=verifySignature(documento,truststore);
      } catch(final RuntimeException ex){
          LOGGER.log(Level.SEVERE,"errore runtime",ex);
          httpExchange.sendResponseHeaders(HTTP_NO_CONTENT, NO_CONTENT);
          return;
      }
      
      LOGGER.log(Level.CONFIG, "Resultado de verificación de firma: {0}", verificationResult);
         
      httpExchange.sendResponseHeaders(HTTP_OK, 1);
      os.writeBoolean(verificationResult);
      
    } catch (final IOException ex) {
      LOGGER.log(Level.WARNING, "error de I/O en comunicación con cliente", ex);
    }

  }
  
  private boolean validateXMLDocument (final Document document) {

    // Validación del árbol DOM
    try{
        final Validator val=schema.newValidator();
        val.validate(new DOMSource(document));
        return true;
                
    }catch(final SAXException ex){
        LOGGER.log(Level.WARNING, "documento XML non valido", ex);
    }catch(final IOException ex){
        LOGGER.log(Level.WARNING, "problema I/O", ex);
    }

    return false;
    
  }
  
  private boolean verifySignature (final Document doc, final KeyStore truststore) {

    final XsignatureParser xsigParser = new XsignatureParser();
    
    try{
        // 1: obtención del elemento <XSIGNATURE>
        final Element xsign=doc.getDocumentElement();


        // 2: obtención del alias contenido en el elemento <NID>.
        final String alias=xsigParser.getNID(xsign).trim();
        LOGGER.log(Level.INFO, "NID: {0}", alias);

        // 3: consultar si en el truststore existe una entrada con ese alias
        if(!truststore.containsAlias(alias)){
            LOGGER.log(Level.WARNING,"NID non presente: {0}",alias);
            return false;
        }

        LOGGER.info("NID conocido");

        // 4: recuperar la clave pública asociada a ese alias
        final Certificate cert= truststore.getCertificate(alias);
        if (cert==null){
            LOGGER.log(Level.WARNING,"certificato non presente, NID: {0}",alias);
            return false;
        }
        
        final PublicKey key=cert.getPublicKey();
        
        LOGGER.info("recuperada clave pública");

        // 5: extraer el elemento <Signature> y validar con ayuda de la clave pública
        final Node signEl=xsigParser.getSignature(xsign);
        final DOMValidateContext contesto=new DOMValidateContext(key, signEl);
        final XMLSignatureFactory signFact=XMLSignatureFactory.getInstance("DOM");
        final XMLSignature sign=signFact.unmarshalXMLSignature(contesto);
        return sign.validate(contesto);
    } catch(final KeyStoreException ex){
        LOGGER.log(Level.SEVERE, "problemi con truststore", ex);
    }catch(final MarshalException ex){
        LOGGER.log(Level.WARNING, "problema di estrazione", ex);
    }catch(final XMLSignatureException ex){
        LOGGER.log(Level.WARNING, "problema di validazione", ex);
    }catch(final IllegalArgumentException ex){
        LOGGER.log(Level.WARNING, "documento XML corrotto", ex);
    }
    return false;
    
  }
  
}
