package tamara.com.auth2.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import tamara.com.auth2.model.UserEntity;
import java.util.Optional;

public interface UserRepository extends JpaRepository<UserEntity, Long> {
    Optional<UserEntity> findByUsername(String username);
}
